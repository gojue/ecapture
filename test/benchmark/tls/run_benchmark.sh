#!/usr/bin/env bash
# Linux-only OpenSSL/eBPF benchmarks for short connections and frequent writes.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"

ECAPTURE_BINARY="${ECAPTURE_BINARY:-$ROOT_DIR/bin/ecapture}"
BENCH_REQUESTS="${BENCH_REQUESTS:-160}"
BENCH_CONCURRENCY="${BENCH_CONCURRENCY:-1}"
BENCH_PAYLOAD_BYTES="${BENCH_PAYLOAD_BYTES:-98304}"
BENCH_DELAY_MS="${BENCH_DELAY_MS:-10}"
BENCH_RUNS="${BENCH_RUNS:-3}"
BENCH_MAP_PAGES="${BENCH_MAP_PAGES:-8192}"
BENCH_TLS_VERSION="${BENCH_TLS_VERSION:-tls13}"
BENCH_MODE="${BENCH_MODE:-text}"
BENCH_WRITE_BYTES="${BENCH_WRITE_BYTES:-0}"
BENCH_FAIL_ON_LOSS="${BENCH_FAIL_ON_LOSS:-0}"
BENCH_ARTIFACT_ROOT="${BENCH_ARTIFACT_ROOT:-/tmp/ecapture-benchmark}"

CAPTURE_PID=""
MONITOR_PID=""
SERVER_PID=""
WORK_DIR=""
CLIENT_BINARY=""
SERVER_BINARY=""
OUTPUT_DECODER=""
SERVER_PORT=""
OPENSSL_LIB=""
INFRA_FAILURES=0
LOSS_FAILURES=0

log() { printf '[benchmark] %s\n' "$*"; }
fail() { printf '[benchmark] ERROR: %s\n' "$*" >&2; exit 1; }

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

validate_positive_integer() {
    local name="$1"
    local value="$2"
    [[ "$value" =~ ^[1-9][0-9]*$ ]] || fail "$name must be a positive integer (got: $value)"
}

stop_monitor() {
    if [[ -n "$MONITOR_PID" ]]; then
        kill "$MONITOR_PID" 2>/dev/null || true
        wait "$MONITOR_PID" 2>/dev/null || true
        MONITOR_PID=""
    fi
}

stop_capture() {
    stop_monitor
    if [[ -z "$CAPTURE_PID" ]]; then
        return 0
    fi
    local status=0 forced=0
    if kill -0 "$CAPTURE_PID" 2>/dev/null; then
        kill -INT "$CAPTURE_PID" 2>/dev/null || true
        local attempt
        for attempt in $(seq 1 50); do
            kill -0 "$CAPTURE_PID" 2>/dev/null || break
            sleep 0.1
        done
    fi
    if kill -0 "$CAPTURE_PID" 2>/dev/null; then
        forced=1
        kill -TERM "$CAPTURE_PID" 2>/dev/null || true
        sleep 0.5
    fi
    if kill -0 "$CAPTURE_PID" 2>/dev/null; then
        kill -KILL "$CAPTURE_PID" 2>/dev/null || true
    fi
    wait "$CAPTURE_PID" 2>/dev/null || status=$?
    CAPTURE_PID=""
    if ((status != 0 || forced != 0)); then
        log "capture shutdown failed (exit=$status, forced=$forced)"
        INFRA_FAILURES=$((INFRA_FAILURES + 1))
    fi
}

cleanup() {
    stop_capture
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ -n "$WORK_DIR" ]]; then
        log "artifacts preserved in $WORK_DIR"
        log "warning: this directory may contain captured plaintext and TLS secrets"
    fi
}

check_environment() {
    [[ "$(uname -s)" == "Linux" ]] || fail "this benchmark requires Linux"
    ((EUID == 0)) || fail "this benchmark requires root; run it with sudo"
    local arch major minor required_major required_minor
    arch="$(uname -m)"
    IFS=. read -r major minor _ <<<"$(uname -r)"
    case "$arch" in
        x86_64) required_major=4; required_minor=18 ;;
        aarch64|arm64) required_major=5; required_minor=5 ;;
        loongarch64|loong64) required_major=6; required_minor=6 ;;
        *) fail "unsupported architecture: $(uname -m)" ;;
    esac
    if ((major < required_major || (major == required_major && minor < required_minor))); then
        fail "kernel $(uname -r) is too old for $arch; need ${required_major}.${required_minor}+"
    fi
    require_command awk
    require_command cc
    require_command find
    require_command free
    require_command getconf
    require_command git
    require_command go
    require_command ldd
    require_command lscpu
    require_command openssl
    require_command ps
    require_command sort
    require_command timeout
    [[ -x "$ECAPTURE_BINARY" ]] || fail "eCapture binary not found: $ECAPTURE_BINARY (build with make all first)"

    validate_positive_integer BENCH_REQUESTS "$BENCH_REQUESTS"
    validate_positive_integer BENCH_CONCURRENCY "$BENCH_CONCURRENCY"
    validate_positive_integer BENCH_PAYLOAD_BYTES "$BENCH_PAYLOAD_BYTES"
    validate_positive_integer BENCH_RUNS "$BENCH_RUNS"
    validate_positive_integer BENCH_MAP_PAGES "$BENCH_MAP_PAGES"
    [[ "$BENCH_DELAY_MS" =~ ^[0-9]+([.][0-9]+)?$ ]] || fail "BENCH_DELAY_MS must be non-negative"
    [[ "$BENCH_TLS_VERSION" == "tls12" || "$BENCH_TLS_VERSION" == "tls13" ]] || \
        fail "BENCH_TLS_VERSION must be tls12 or tls13"
    [[ "$BENCH_MODE" == "text" || "$BENCH_MODE" == "keylog" ]] || \
        fail "BENCH_MODE must be text or keylog"
    if [[ ! "$BENCH_WRITE_BYTES" =~ ^(0|[1-9][0-9]{0,9})$ ]] || ((BENCH_WRITE_BYTES > 2147483647)); then
        fail "BENCH_WRITE_BYTES must be 0 through 2147483647"
    fi
    [[ "$BENCH_MODE" == "keylog" || "$BENCH_WRITE_BYTES" == "0" ]] || \
        fail "Nonzero BENCH_WRITE_BYTES requires keylog mode; text markers need whole-request writes"
    [[ "$BENCH_FAIL_ON_LOSS" == "0" || "$BENCH_FAIL_ON_LOSS" == "1" ]] || \
        fail "BENCH_FAIL_ON_LOSS must be 0 or 1"
}

build_fixtures() {
    mkdir -p "$BENCH_ARTIFACT_ROOT"
    WORK_DIR="$(mktemp -d "$BENCH_ARTIFACT_ROOT/tls.XXXXXX")"
    chmod 700 "$WORK_DIR"
    CLIENT_BINARY="$WORK_DIR/openssl_bench_client"
    SERVER_BINARY="$WORK_DIR/tls_bench_server"
    OUTPUT_DECODER="$WORK_DIR/output_decoder"

    cc -O2 -Wall -Wextra -Werror -o "$CLIENT_BINARY" \
        "$SCRIPT_DIR/fixtures/c/openssl_client.c" -lssl -lcrypto
    go build -o "$SERVER_BINARY" "$SCRIPT_DIR/fixtures/server/main.go"
    go -C "$ROOT_DIR" build -o "$OUTPUT_DECODER" ./test/e2e/fixtures/ecaptureq_assert

    OPENSSL_LIB="$(ldd "$CLIENT_BINARY" | awk '$1 ~ /^libssl[.]so/ {print $3; exit}')"
    [[ -n "$OPENSSL_LIB" && -f "$OPENSSL_LIB" ]] || fail "could not resolve libssl used by benchmark client"
}

write_environment() {
    {
        printf 'date: '
        date -Iseconds
        printf 'repository_commit: '
        git -C "$ROOT_DIR" rev-parse HEAD
        printf 'benchmark_config: requests=%s concurrency=%s payload_bytes=%s delay_ms=%s runs=%s map_pages=%s tls=%s mode=%s write_bytes=%s\n' \
            "$BENCH_REQUESTS" "$BENCH_CONCURRENCY" "$BENCH_PAYLOAD_BYTES" "$BENCH_DELAY_MS" \
            "$BENCH_RUNS" "$BENCH_MAP_PAGES" "$BENCH_TLS_VERSION" "$BENCH_MODE" "$BENCH_WRITE_BYTES"
        printf 'client_libssl: %s\n' "$OPENSSL_LIB"
        printf 'page_size_bytes: '
        getconf PAGESIZE
        uname -a
        cat /etc/os-release
        lscpu
        free -h
        openssl version -a
        go version
        cc --version
        "$ECAPTURE_BINARY" --version || true
        ldd "$CLIENT_BINARY"
    } >"$WORK_DIR/environment.txt" 2>&1
}

start_server() {
    local ready_file="$WORK_DIR/server.addr"
    "$SERVER_BINARY" --listen 127.0.0.1:0 --ready-file "$ready_file" \
        >"$WORK_DIR/server.log" 2>&1 &
    SERVER_PID=$!

    local attempt address
    for ((attempt = 0; attempt < 100; attempt++)); do
        if [[ -s "$ready_file" ]]; then
            address="$(tr -d '\r\n' <"$ready_file")"
            SERVER_PORT="${address##*:}"
            return 0
        fi
        kill -0 "$SERVER_PID" 2>/dev/null || fail "TLS fixture exited before becoming ready"
        sleep 0.05
    done
    fail "timed out waiting for TLS fixture"
}

monitor_capture() {
    local sample_file="$1"
    : >"$sample_file"
    while kill -0 "$CAPTURE_PID" 2>/dev/null; do
        ps -p "$CAPTURE_PID" -o %cpu= -o rss= >>"$sample_file" 2>/dev/null || true
        sleep 0.2
    done
}

start_capture() {
    local capture_log="$1"
    local event_log="$2"
    local sample_file="$3"
    : >"$capture_log"
    : >"$event_log"

    local -a mode_flags
    if [[ "$BENCH_MODE" == text ]]; then
        mode_flags=(--text-source pcapng --ifname lo)
    else
        mode_flags=(--keylogfile "$event_log")
    fi

    "$ECAPTURE_BINARY" tls \
        --libssl "$OPENSSL_LIB" \
        --model "$BENCH_MODE" \
        --mapsize "$BENCH_MAP_PAGES" \
        "${mode_flags[@]}" \
        --output "$capture_log.jsonl" >"$capture_log" 2>&1 &
    CAPTURE_PID=$!

    local attempt
    for attempt in $(seq 1 100); do
        if ! kill -0 "$CAPTURE_PID" 2>/dev/null; then
            tail -n 100 "$capture_log" "$capture_log.jsonl" >&2 || true
            fail "eCapture exited during initialization"
        fi
        if grep -Fqi 'probe started successfully' "$capture_log.jsonl" 2>/dev/null; then
            monitor_capture "$sample_file" &
            MONITOR_PID=$!
            return 0
        fi
        sleep 0.1
    done
    tail -n 100 "$capture_log" "$capture_log.jsonl" >&2 || true
    fail "timed out waiting for eCapture to start"
}

decode_capture_outputs() {
    local capture_log="$1" event_log="$2"
    local -a format_flags
    if [[ "$BENCH_MODE" == text ]]; then
        format_flags=(--sensitive=true --extract-events "$event_log")
    else
        # Native NSS records are written only to --keylogfile. The JSON file
        # must contain runtime logs and no captured events in this mode.
        format_flags=(--logs-only)
    fi
    if ! "$OUTPUT_DECODER" --json-input "$capture_log.jsonl" --format "$BENCH_MODE" \
        --extract-logs "$capture_log.runtime" "${format_flags[@]}" \
        >"$capture_log.validation" 2>&1; then
        log "capture output failed Protobuf v2 JSON validation"
        INFRA_FAILURES=$((INFRA_FAILURES + 1))
        return 1
    fi
    cat "$capture_log.runtime" >>"$capture_log"
}

wait_for_batch() {
    local -n batch_pids_ref=$1
    local pid
    for pid in "${batch_pids_ref[@]}"; do
        if ! wait "$pid"; then
            INFRA_FAILURES=$((INFRA_FAILURES + 1))
        fi
    done
    batch_pids_ref=()
}

count_unique_markers() {
    local event_log="$1"
    local marker_prefix="$2"
    if [[ ! -s "$event_log" ]]; then
        printf '0\n'
        return 0
    fi
    # %06d sets a minimum width. Keep the whole ID and count only IDs issued by this run.
    { grep -aoE "${marker_prefix}[0-9]{6,}" "$event_log" || [[ $? == 1 ]]; } |
        LC_ALL=C sort -u |
        awk -F_ -v limit="$BENCH_REQUESTS" '
            length($NF) > 6 && substr($NF, 1, 1) == "0" {next}
            $NF >= 1 && $NF <= limit {count++}
            END {print count + 0}'
}

sum_lost_samples() {
    local capture_log="$1"
    if [[ ! -s "$capture_log" ]]; then
        printf '0\n'
        return 0
    fi
    { grep -aoE 'lost_samples[=:][[:space:]]*[0-9]+' "$capture_log" || true; } |
        awk -F'[=:]' '{gsub(/[[:space:]]/, "", $2); sum += $2} END {print sum + 0}'
}

keylog_records() {
    awk -v tls="$BENCH_TLS_VERSION" '
        BEGIN {
            if (tls == "tls12") {
                labels["CLIENT_RANDOM"] = 1
            } else {
                labels["CLIENT_HANDSHAKE_TRAFFIC_SECRET"] = 1
                labels["SERVER_HANDSHAKE_TRAFFIC_SECRET"] = 1
                labels["CLIENT_TRAFFIC_SECRET_0"] = 1
                labels["SERVER_TRAFFIC_SECRET_0"] = 1
            }
        }
        NF == 3 && ($1 in labels) && length($2) == 64 && $2 ~ /^[[:xdigit:]]+$/ &&
            $3 ~ /^[[:xdigit:]]+$/ &&
            (length($3) == 96 || (tls == "tls13" && length($3) == 64)) {
                print $1, tolower($2), tolower($3)
            }
    ' "$@" | sort -u
}

run_load() {
    local phase="$1"
    local run="$2"
    local run_dir="$WORK_DIR/${run}-${phase}"
    local client_dir="$run_dir/clients"
    local capture_log="$run_dir/ecapture.log"
    local event_log="$run_dir/events.log"
    local sample_file="$run_dir/ecapture-process.tsv"
    local prefix="ECAPTURE_BENCH_${run}_${phase^^}_$$_"
    local delay_seconds
    delay_seconds="$(awk -v delay="$BENCH_DELAY_MS" 'BEGIN {printf "%.6f", delay / 1000}')"

    mkdir -p "$client_dir"
    if [[ "$phase" == "capture" ]]; then
        start_capture "$capture_log" "$event_log" "$sample_file"
    fi

    local started_ns finished_ns request token result_file error_file reference_file
    local -a batch_pids=()
    started_ns="$(date +%s%N)"
    for ((request = 1; request <= BENCH_REQUESTS; request++)); do
        token="$(printf '%sREQ_%06d' "$prefix" "$request")"
        result_file="$(printf '%s/%06d.duration' "$client_dir" "$request")"
        error_file="$(printf '%s/%06d.stderr' "$client_dir" "$request")"
        reference_file=""
        if [[ "$BENCH_MODE" == "keylog" ]]; then
            reference_file="$(printf '%s/%06d.keys' "$client_dir" "$request")"
        fi
        BENCH_REFERENCE_KEYLOG="$reference_file" timeout 30 "$CLIENT_BINARY" \
            127.0.0.1 "$SERVER_PORT" "$token" "$BENCH_PAYLOAD_BYTES" \
            "$BENCH_TLS_VERSION" "$BENCH_WRITE_BYTES" >"$result_file" 2>"$error_file" &
        batch_pids+=("$!")

        if [[ "$BENCH_DELAY_MS" != "0" ]]; then
            sleep "$delay_seconds"
        fi
        if ((${#batch_pids[@]} == BENCH_CONCURRENCY || request == BENCH_REQUESTS)); then
            wait_for_batch batch_pids
        fi
    done
    finished_ns="$(date +%s%N)"

    if [[ "$phase" == "capture" ]]; then
        sleep 2
        if ! kill -0 "$CAPTURE_PID" 2>/dev/null; then
            log "eCapture exited before capture run $run completed"
            INFRA_FAILURES=$((INFRA_FAILURES + 1))
        fi
        stop_capture
        decode_capture_outputs "$capture_log" "$event_log" || true
    fi

    local durations_file="$run_dir/durations-us.txt"
    find "$client_dir" -type f -name '*.duration' -size +0c -exec awk 'NF == 1 && $1 ~ /^[0-9]+$/ {print $1}' {} + \
        | sort -n >"$durations_file"

    local successes wall_ms requests_per_second p50 p95 p99
    successes="$(awk 'END {print NR}' "$durations_file")"
    wall_ms="$(((finished_ns - started_ns) / 1000000))"
    requests_per_second="$(awk -v count="$successes" -v ms="$wall_ms" \
        'BEGIN {if (ms == 0) print "0.00"; else printf "%.2f", count * 1000 / ms}')"
    read -r p50 p95 p99 < <(awk '
        {values[NR] = $1}
        END {
            if (NR == 0) {print "0 0 0"; exit}
            p50 = int((NR * 50 + 99) / 100)
            p95 = int((NR * 95 + 99) / 100)
            p99 = int((NR * 99 + 99) / 100)
            print values[p50], values[p95], values[p99]
        }' "$durations_file")

    local expected_requests="-" expected_responses="-"
    local captured_requests="-" captured_responses="-" loss_pct="-" lost_samples="-"
    local cpu_avg="-" rss_max="-" capture_errors="-"
    local expected_keys="-" captured_keys="-" key_loss_pct="-"
    if [[ "$BENCH_MODE" == "text" ]]; then
        expected_requests="$BENCH_REQUESTS"
        expected_responses="$BENCH_REQUESTS"
    else
        local -a reference_files=("$client_dir"/*.keys)
        local reference_keys="$run_dir/reference.keys"
        : >"$reference_keys"
        if [[ -f "${reference_files[0]}" ]]; then
            keylog_records "${reference_files[@]}" >"$reference_keys"
        fi
        expected_keys="$(awk 'END {print NR}' "$reference_keys")"
        local keys_per_connection=1
        [[ "$BENCH_TLS_VERSION" == "tls13" ]] && keys_per_connection=4
        if ((expected_keys != BENCH_REQUESTS * keys_per_connection)); then
            log "$phase run $run has an incomplete reference keylog ($expected_keys records)"
            INFRA_FAILURES=$((INFRA_FAILURES + 1))
        fi
    fi
    if [[ "$phase" == "capture" ]]; then
        local missing_records=0 records_incomplete=0
        if [[ "$BENCH_MODE" == "text" ]]; then
            captured_requests="$(count_unique_markers "$event_log" "${prefix}REQ_")"
            captured_responses="$(count_unique_markers "$event_log" "${prefix}RESP_")"
            missing_records="$((BENCH_REQUESTS * 2 - captured_requests - captured_responses))"
            loss_pct="$(awk -v expected="$((BENCH_REQUESTS * 2))" -v missing="$missing_records" \
                'BEGIN {if (missing < 0) missing = 0; printf "%.4f", missing * 100 / expected}')"
            if ((captured_requests != BENCH_REQUESTS || captured_responses != BENCH_REQUESTS)); then
                records_incomplete=1
            fi
        else
            keylog_records "$event_log" >"$run_dir/captured.keys"
            captured_keys="$(awk 'NR == FNR {expected[$0] = 1; next}
                $0 in expected {matched[$0] = 1}
                END {for (record in matched) count++; print count + 0}' \
                "$run_dir/reference.keys" "$run_dir/captured.keys")"
            missing_records="$((expected_keys - captured_keys))"
            ((missing_records == 0)) || records_incomplete=1
            key_loss_pct="$(awk -v expected="$expected_keys" -v missing="$missing_records" \
                'BEGIN {if (expected == 0) print "-"; else printf "%.4f", missing * 100 / expected}')"
        fi
        lost_samples="$(sum_lost_samples "$capture_log")"
        read -r cpu_avg rss_max < <(awk '
            NF >= 2 {cpu += $1; count++; if ($2 > rss) rss = $2}
            END {if (count == 0) print "0.00 0"; else printf "%.2f %d\n", cpu / count, rss}
        ' "$sample_file")
        capture_errors="$({ grep -Eic '(^|[[:space:]])FTL([[:space:]]|$)|panic:|Failed to decode event|failed to (load|attach|start)' \
            "$capture_log" || true; })"
        if ((capture_errors > 0)); then
            log "capture run $run reported $capture_errors fatal/decode/start errors"
            INFRA_FAILURES=$((INFRA_FAILURES + 1))
        fi
        if [[ "$BENCH_FAIL_ON_LOSS" == "1" ]] && \
           ((records_incomplete != 0 || lost_samples != 0)); then
            LOSS_FAILURES=$((LOSS_FAILURES + 1))
        fi
    fi

    if ((successes != BENCH_REQUESTS)); then
        log "$phase run $run completed only $successes/$BENCH_REQUESTS requests"
    fi
    printf '%s\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$phase" "$run" "$BENCH_REQUESTS" "$successes" "$wall_ms" "$requests_per_second" \
        "$p50" "$p95" "$p99" "$expected_requests" "$captured_requests" "$expected_responses" \
        "$captured_responses" "$loss_pct" "$lost_samples" "$capture_errors" "$cpu_avg" "$rss_max" \
        "$BENCH_MODE" "$BENCH_WRITE_BYTES" "$expected_keys" "$captured_keys" "$key_loss_pct" \
        >>"$WORK_DIR/summary.tsv"
}

write_comparison() {
    awk -F '\t' 'BEGIN {
        OFS = "\t"
        print "run", "throughput_delta_pct", "p99_delta_pct", "marker_loss_pct", "perf_lost_samples", "capture_errors", "ecapture_cpu_avg_pct", "ecapture_rss_max_kb", "capture_mode", "write_bytes", "keylog_loss_pct"
    }
    NR == 1 {next}
    $1 == "baseline" {base_rps[$2] = $6; base_p99[$2] = $9; next}
    $1 == "capture" {
        rps_delta = base_rps[$2] == 0 ? 0 : ($6 - base_rps[$2]) * 100 / base_rps[$2]
        p99_delta = base_p99[$2] == 0 ? 0 : ($9 - base_p99[$2]) * 100 / base_p99[$2]
        printf "%d\t%.2f\t%.2f\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", $2, rps_delta, p99_delta, $14, $15, $16, $17, $18, $19, $20, $23
    }' "$WORK_DIR/summary.tsv" >"$WORK_DIR/comparison.tsv"
}

main() {
    check_environment
    umask 077
    trap cleanup EXIT
    trap 'exit 130' INT TERM
    build_fixtures
    write_environment
    start_server

    {
        printf 'phase\trun\trequests\tsuccesses\twall_ms\trequests_per_sec\tp50_us\tp95_us\tp99_us\t'
        printf 'expected_request_markers\tcaptured_request_markers\texpected_response_markers\t'
        printf 'captured_response_markers\tmarker_loss_pct\tperf_lost_samples\tcapture_errors\t'
        printf 'ecapture_cpu_avg_pct\tecapture_rss_max_kb\tcapture_mode\twrite_bytes\t'
        printf 'expected_keylog_records\tcaptured_keylog_records\tkeylog_loss_pct\n'
    } >"$WORK_DIR/summary.tsv"

    log "OpenSSL library: $OPENSSL_LIB"
    log "mode=$BENCH_MODE write_bytes=$BENCH_WRITE_BYTES requests=$BENCH_REQUESTS concurrency=$BENCH_CONCURRENCY payload_bytes=$BENCH_PAYLOAD_BYTES delay_ms=$BENCH_DELAY_MS runs=$BENCH_RUNS map_pages=$BENCH_MAP_PAGES"
    local run
    for ((run = 1; run <= BENCH_RUNS; run++)); do
        log "run $run/$BENCH_RUNS: baseline"
        run_load baseline "$run"
        log "run $run/$BENCH_RUNS: eCapture $BENCH_MODE mode"
        run_load capture "$run"
    done
    write_comparison

    log "raw summary:"
    awk -F '\t' '{printf "  %s\n", $0}' "$WORK_DIR/summary.tsv"
    log "baseline comparison (negative throughput is overhead; positive p99 is added latency):"
    awk -F '\t' '{printf "  %s\n", $0}' "$WORK_DIR/comparison.tsv"

    if ((INFRA_FAILURES > 0)); then
        fail "$INFRA_FAILURES benchmark client processes failed"
    fi
    if ((LOSS_FAILURES > 0)); then
        fail "$LOSS_FAILURES capture runs exceeded the zero-loss requirement"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
