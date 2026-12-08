#!/usr/bin/env bash
# Shared, host-side assertions and result reporting for eCapture E2E tests.

if [[ -n "${ECAPTURE_E2E_TESTLIB_LOADED:-}" ]]; then
    return 0
fi
readonly ECAPTURE_E2E_TESTLIB_LOADED=1

readonly E2E_RED='\033[0;31m'
readonly E2E_GREEN='\033[0;32m'
readonly E2E_YELLOW='\033[1;33m'
readonly E2E_BLUE='\033[0;34m'
readonly E2E_NC='\033[0m'

log_info() { printf "%b[INFO]%b %s\n" "$E2E_BLUE" "$E2E_NC" "$*"; }
log_success() { printf "%b[PASS]%b %s\n" "$E2E_GREEN" "$E2E_NC" "$*"; }
log_warn() { printf "%b[WARN]%b %s\n" "$E2E_YELLOW" "$E2E_NC" "$*"; }
log_error() { printf "%b[FAIL]%b %s\n" "$E2E_RED" "$E2E_NC" "$*" >&2; }

E2E_TOTAL=0
E2E_PASSED=0
E2E_FAILED=0
E2E_FAILED_CASES=()
E2E_PACKET_CAPTURE_PID=""

run_case() {
    local name="$1"
    shift

    E2E_TOTAL=$((E2E_TOTAL + 1))
    log_info "CASE $name"
    if "$@"; then
        E2E_PASSED=$((E2E_PASSED + 1))
        log_success "$name"
        return 0
    fi

    E2E_FAILED=$((E2E_FAILED + 1))
    E2E_FAILED_CASES+=("$name")
    log_error "$name"
    return 0
}

print_summary() {
    local suite="$1"
    log_info "$suite: $E2E_PASSED/$E2E_TOTAL cases passed"
    if ((E2E_FAILED > 0)); then
        log_error "Failed cases: ${E2E_FAILED_CASES[*]}"
        return 1
    fi
    return 0
}

require_command() {
    local command_name="$1"
    if ! command -v "$command_name" >/dev/null 2>&1; then
        log_error "Required command not found: $command_name"
        return 1
    fi
}

assert_file_nonempty() {
    local file="$1"
    local description="${2:-file}"
    if [[ ! -s "$file" ]]; then
        log_error "$description is missing or empty: $file"
        return 1
    fi
}

assert_file_contains() {
    local file="$1"
    local literal="$2"
    local description="${3:-expected text}"
    assert_file_nonempty "$file" "$description" || return 1
    if ! grep -Fq -- "$literal" "$file"; then
        log_error "$description not found in $file: $literal"
        tail -n 80 "$file" >&2 || true
        return 1
    fi
}

wait_for_file_contains() {
    local file="$1"
    local literal="$2"
    local description="$3"
    local attempt
    for ((attempt = 0; attempt < 40; attempt++)); do
        if [[ -f "$file" ]] && grep -Fq -- "$literal" "$file"; then
            return 0
        fi
        sleep 0.05
    done
    log_error "$description did not arrive before capture shutdown"
    return 1
}

assert_chunks_in_order() {
    local file="$1"
    local token="$2"
    local count="$3"
    local description="${4:-body chunks}"
    local i line prev=0

    assert_file_nonempty "$file" "$description" || return 1
    for ((i = 0; i < count; i++)); do
        # A marker occupies its own line inside the reconstructed body, so the
        # word boundary prevents CHUNK_1 from also matching CHUNK_10.
        line="$(grep -aEn -- "${token}_CHUNK_${i}\b" "$file" | head -n 1 | cut -d: -f1)"
        if [[ -z "$line" ]]; then
            log_error "$description chunk $i not found in $file"
            return 1
        fi
        if ((line <= prev)); then
            log_error "$description chunk $i out of order in $file (line $line, previous $prev)"
            return 1
        fi
        prev=$line
    done
}

assert_file_not_contains() {
    local file="$1"
    local literal="$2"
    local description="${3:-unexpected text}"
    assert_file_nonempty "$file" "$description" || return 1
    if grep -Fq -- "$literal" "$file"; then
        log_error "$description found in $file: $literal"
        grep -Fn -- "$literal" "$file" | tail -n 40 >&2 || true
        return 1
    fi
}

assert_pcapng_terminal_logs() {
    local file="$1" module="$2"
    if ! grep -Eq "^\[log_type=log module=$module\] .*Probe initialized" "$file"; then
        log_error "Missing labeled $module initialization log in $file"
        return 1
    fi
    if grep -Eq '^\[log_type=event |encoded_bytes=' "$file"; then
        log_error "Found capture event output in the pcapng terminal log $file"
        return 1
    fi
}

assert_output_isolation() {
    local operational_log="$1"
    local event_output="$2"
    local captured_token="$3"
    assert_file_contains "$operational_log" "Probe initialized" \
        "BaseProbe initialization in operational log projection" || return 1
    assert_file_contains "$operational_log" "Probe closed" \
        "BaseProbe shutdown in operational log projection" || return 1
    assert_file_not_contains "$operational_log" "$captured_token" \
        "captured payload in operational log" || return 1
    assert_file_not_contains "$event_output" "Probe initialized" \
        "operational lifecycle in captured-event output" || return 1
}

print_plaintext_preview() {
    local file="$1"
    local token="$2"
    local label="$3"
    local prefix="${4:-}"
    local line preview

    # The fixture puts the token in both a response header and the body.  The
    # final occurrence carries the more useful request/protocol context.
    line="$(grep -aF -- "$token" "$file" | tail -n 1)" || {
        log_error "Captured plaintext token not found for $label: $token"
        return 1
    }
    preview="$token${line#*"$token"}"
    preview="$(printf '%s' "$preview" | tr '\r\n\t' '   ' | cut -c1-50)"
    if [ -n "$prefix" ]; then
        preview="$prefix $preview"
    fi
    printf "%b[PLAINTEXT]%b %s: %s\n" "$E2E_GREEN" "$E2E_NC" "$label" "$preview"
}

start_packet_capture() {
    local interface="$1"
    local capture_filter="$2"
    local capture_file="$3"
    local capture_log="$4"

    : >"$capture_log"
    # Open the artifact from the invoking shell.  tshark drops privileges when
    # started as root and cannot itself traverse root-owned mktemp directories.
    tshark -n -i "$interface" -f "$capture_filter" -w - >"$capture_file" 2>"$capture_log" &
    E2E_PACKET_CAPTURE_PID=$!

    local attempt
    for attempt in $(seq 1 30); do
        if ! kill -0 "$E2E_PACKET_CAPTURE_PID" 2>/dev/null; then
            wait "$E2E_PACKET_CAPTURE_PID" 2>/dev/null || true
            log_error "Packet capture exited during initialization"
            cat "$capture_log" >&2 || true
            E2E_PACKET_CAPTURE_PID=""
            return 1
        fi
        if [[ -s "$capture_file" ]]; then
            return 0
        fi
        sleep 0.1
    done

    log_error "Timed out waiting for packet capture"
    stop_packet_capture
    cat "$capture_log" >&2 || true
    return 1
}

stop_packet_capture() {
    if [[ -z "$E2E_PACKET_CAPTURE_PID" ]]; then
        return 0
    fi

    if kill -0 "$E2E_PACKET_CAPTURE_PID" 2>/dev/null; then
        kill -INT "$E2E_PACKET_CAPTURE_PID" 2>/dev/null || true
        local attempt
        for attempt in $(seq 1 30); do
            if ! kill -0 "$E2E_PACKET_CAPTURE_PID" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
    fi
    if kill -0 "$E2E_PACKET_CAPTURE_PID" 2>/dev/null; then
        kill -TERM "$E2E_PACKET_CAPTURE_PID" 2>/dev/null || true
    fi
    wait "$E2E_PACKET_CAPTURE_PID" 2>/dev/null || true
    E2E_PACKET_CAPTURE_PID=""
}

assert_tls_plaintext_preview() {
    local pcap_file="$1"
    local keylog_file="$2"
    local token="$3"
    local label="$4"
    local tls_stream="${5:-0}"
    local plaintext_file="${pcap_file}.stream-${tls_stream}.plaintext.txt"
    local tshark_log="${pcap_file}.stream-${tls_stream}.tshark.log"

    assert_file_nonempty "$pcap_file" "packet capture for $label" || return 1
    assert_file_nonempty "$keylog_file" "NSS keylog for $label" || return 1
    if ! tshark -n -r "$pcap_file" -o "tls.keylog_file:$keylog_file" \
        -q -z "follow,tls,ascii,$tls_stream" >"$plaintext_file" 2>"$tshark_log"; then
        log_error "tshark could not decrypt $label (TLS stream $tls_stream)"
        cat "$tshark_log" >&2 || true
        return 1
    fi
    assert_file_contains "$plaintext_file" "$token" \
        "decrypted TLS plaintext for $label (TLS stream $tls_stream)" || return 1
    print_plaintext_preview "$plaintext_file" "$token" "$label"
}

assert_pcapng_plaintext_preview() {
    local pcap_file="$1"
    local token="$2"
    local label="$3"
    local tls_stream="${4:-0}"
    local plaintext_file="${pcap_file}.stream-${tls_stream}.plaintext.txt"
    local tshark_log="${pcap_file}.stream-${tls_stream}.tshark.log"
    local client_random_file="${pcap_file}.stream-${tls_stream}.client-randoms.txt"
    local client_random_log="${pcap_file}.stream-${tls_stream}.client-randoms.tshark.log"
    local client_random keylog_file

    assert_file_nonempty "$pcap_file" "pcapng capture for $label" || return 1
    require_command editcap || return 1
    # Low-latency output can write DSBs after the packets they decrypt. Preload
    # only this capture's embedded secrets so tshark can also decrypt those
    # packets, overriding any keylog configured in the host's profile.
    keylog_file="$(mktemp "${pcap_file}.embedded-keys.XXXXXX")" || return 1
    if ! editcap --extract-secrets "$pcap_file" - >"$keylog_file" 2>"$tshark_log" ||
        [[ ! -s "$keylog_file" ]]; then
        rm -f -- "$keylog_file"
        log_error "Could not extract embedded pcapng secrets for $label (editcap >= 4.4 required)"
        cat "$tshark_log" >&2 || true
        return 1
    fi
    if ! tshark -n -r "$pcap_file" -o "tls.keylog_file:$keylog_file" \
        -q -z "follow,tls,ascii,$tls_stream" \
        >"$plaintext_file" 2>"$tshark_log"; then
        rm -f -- "$keylog_file"
        log_error "tshark could not decrypt embedded pcapng secrets for $label (TLS stream $tls_stream)"
        cat "$tshark_log" >&2 || true
        return 1
    fi
    rm -f -- "$keylog_file"
    assert_file_contains "$plaintext_file" "$token" \
        "DSB-decrypted TLS plaintext for $label (TLS stream $tls_stream)" || return 1

    if ! tshark -n -r "$pcap_file" \
        -Y "tcp.stream == $tls_stream && tls.handshake.type == 1" \
        -T fields -e tls.handshake.random >"$client_random_file" 2>"$client_random_log"; then
        log_error "tshark could not extract CLIENT_RANDOM for $label"
        cat "$client_random_log" >&2 || true
        return 1
    fi
    client_random="$(awk 'NF { value=$1; gsub(/[:,]/, "", value); print value; exit }' "$client_random_file")"
    if [[ ! "$client_random" =~ ^[0-9A-Fa-f]{64}$ ]]; then
        log_error "Invalid or missing CLIENT_RANDOM for $label"
        return 1
    fi

    print_plaintext_preview "$plaintext_file" "$token" "$label" \
        "CLIENT_RANDOM=$client_random"
}

assert_http_event_timestamps_current() {
    local event_file="$1"
    local label="$2"
    local now timestamp event_epoch delta count=0
    now="$(date -u +%s)"
    while IFS= read -r timestamp; do
        event_epoch="$(date -u -d "$timestamp" +%s)" || {
            log_error "Invalid HTTP event timestamp for $label: $timestamp"
            return 1
        }
        delta=$((now - event_epoch))
        if ((delta < -120 || delta > 120)); then
            log_error "HTTP event timestamp is not current for $label: $timestamp"
            return 1
        fi
        count=$((count + 1))
    done < <(sed -nE 's/^\[([0-9]{4}-[0-9T:.+Z-]+)\] http\/(1\.1|2) (request|response) .*/\1/p' "$event_file")
    if ((count == 0)); then
        log_error "No timestamped HTTP events found for $label"
        return 1
    fi
}

assert_no_capture_errors() {
    local log_file="$1"
    assert_file_nonempty "$log_file" "eCapture log" || return 1

    local error_pattern='(^|[[:space:]])FTL([[:space:]]|$)|panic:|Failed to (decode|preprocess|dispatch) event|No handler supports event|lost [1-9][0-9]* samples|Perf buffer full, samples lost|lost_samples"?[=:][[:space:]]*[1-9][0-9]*|pcap write packet channel full|pcapng packet queue full|keylog write channel full|failed to write packet to pcapng|save pcapng err|failed to write (queued DSB to pcapng|DSB on shutdown)|failed to flush (after DSB write|on shutdown)|failed to (load|attach|start)'
    if grep -Eiq "$error_pattern" "$log_file"; then
        log_error "eCapture reported a fatal, decode, preprocess, dispatch, loss, pcap write, load, attach, or start error"
        grep -Ein "$error_pattern" "$log_file" | tail -n 40 >&2 || true
        return 1
    fi
}

assert_keylog() {
    local keylog_file="$1"
    assert_file_nonempty "$keylog_file" "NSS keylog" || return 1

    local keylog_pattern='^(CLIENT_RANDOM|CLIENT_EARLY_TRAFFIC_SECRET|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_[0-9]+|SERVER_TRAFFIC_SECRET_[0-9]+|EXPORTER_SECRET) [0-9A-Fa-f]{64} [0-9A-Fa-f]{32,}$'
    if ! grep -Eq "$keylog_pattern" "$keylog_file"; then
        log_error "No valid NSS keylog line found in $keylog_file"
        head -n 20 "$keylog_file" >&2 || true
        return 1
    fi

    if grep -Evq "^#|^[[:space:]]*$|$keylog_pattern" "$keylog_file"; then
        log_error "Malformed line found in NSS keylog: $keylog_file"
        grep -Env "^#|^[[:space:]]*$|$keylog_pattern" "$keylog_file" | head -n 20 >&2 || true
        return 1
    fi
}

mode_enabled() {
    local requested="$1"
    local mode
    for mode in ${E2E_MODES:-text keylog pcapng}; do
        if [[ "$mode" == "$requested" ]]; then
            return 0
        fi
    done
    return 1
}

validate_modes() {
    local mode
    for mode in ${E2E_MODES:-text keylog pcapng}; do
        case "$mode" in
            text|keylog|pcapng) ;;
            *)
                log_error "Unsupported E2E mode '$mode'; expected text, keylog, or pcapng"
                return 1
                ;;
        esac
    done
}
