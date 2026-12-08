#!/usr/bin/env bash
# Monitor (process auto-discovery) E2E tests for supported Ubuntu and Debian
# hosts. The monitor is host-wide: besides the fixtures it may attach to other
# processes on the host that use OpenSSL or Go TLS.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/e2e/linux/common.sh
source "$SCRIPT_DIR/common.sh"

GO_CLIENT=""
OPENSSL_CLIENT=""
OPENSSL_LIB=""

build_go_client() {
    GO_CLIENT="$WORK_DIR/helpers/go_https_client"
    CGO_ENABLED=0 go build -o "$GO_CLIENT" "$E2E_DIR/go_https_client.go"
}

# The OpenSSL fixture loads a private copy of the system libssl, so its
# attachment has its own file identity and log line.
build_openssl_client() {
    local system_client="$WORK_DIR/helpers/openssl_system_client"
    local lib_dir="$WORK_DIR/helpers/openssl-lib"
    local system_lib system_crypto
    OPENSSL_CLIENT="$WORK_DIR/helpers/openssl_client"
    cc -O2 -Wall -Wextra -Werror \
        -o "$system_client" "$E2E_DIR/fixtures/c/openssl_client.c" -lssl -lcrypto
    system_lib="$(resolve_linked_library "$system_client" 'libssl[.]so')"
    system_crypto="$(resolve_linked_library "$system_client" 'libcrypto[.]so')"
    mkdir -p "$lib_dir"
    OPENSSL_LIB="$lib_dir/$(basename "$system_lib")"
    cp -L -- "$system_lib" "$OPENSSL_LIB"
    cp -L -- "$system_crypto" "$lib_dir/$(basename "$system_crypto")"
    cc -O2 -Wall -Wextra -Werror -Wl,-rpath,"$lib_dir" \
        -o "$OPENSSL_CLIENT" "$E2E_DIR/fixtures/c/openssl_client.c" -lssl -lcrypto
    [[ "$(resolve_linked_library "$OPENSSL_CLIENT" 'libssl[.]so')" == "$OPENSSL_LIB" ]] || {
        log_error "OpenSSL fixture did not load its private library"
        return 1
    }
}

# attached_in <log> <path> succeeds once the monitor logged an attachment of
# path. Records in a JSON Lines file escape quotes, not slashes.
attached_in() {
    grep -F 'monitor target attached' "$1" 2>/dev/null | grep -Fq -- "$2"
}

# wait_for_initial_scan <log> waits up to 60 s: the scan inspects every
# process on the host.
wait_for_initial_scan() {
    local attempt
    for ((attempt = 0; attempt < 600; attempt++)); do
        grep -Fq 'initial process scan complete' "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    log_error "monitor initial process scan did not complete"
    return 1
}

# run_until_attached <log> <path> <label> <command...> runs a client process
# until the monitor reports the file it uses as attached. A never-seen file is
# attached shortly after exec, which can lose the race against the first
# handshake of a short-lived client; later executions are covered from exec.
run_until_attached() {
    local log="$1" path="$2" label="$3" attempt
    shift 3
    for attempt in 1 2 3 4 5; do
        "$@" || {
            log_error "$label client failed (attempt $attempt)"
            return 1
        }
        sleep 0.5
        if attached_in "$log" "$path"; then
            log_info "$label attached after $attempt run(s)"
            return 0
        fi
    done
    log_error "monitor did not attach $label ($path)"
    return 1
}

case_discovery() {
    local capture_log="$WORK_DIR/monitor.ecapture.log"
    local operational_log="$WORK_DIR/monitor.operational.log"
    local ops="$operational_log.logs.jsonl"
    local keylog_file="$WORK_DIR/monitor.keys.log"
    local packet_file="$WORK_DIR/monitor.pcapng"
    local packet_log="$WORK_DIR/monitor.tshark-capture.log"

    start_packet_capture lo "tcp port $TLS_SERVER_PORT" "$packet_file" "$packet_log" || return 1
    # The Go TLS fixture server runs before the monitor starts, so it is found
    # by the initial /proc scan. The clients below are found from exec events.
    if ! start_capture "$capture_log" monitor --model keylog \
        --output "$ops" --keylogfile "$keylog_file"; then
        stop_packet_capture
        return 1
    fi
    local ok=1
    wait_for_initial_scan "$ops" || ok=0
    if ((ok)); then
        run_until_attached "$ops" "$OPENSSL_LIB" "OpenSSL" \
            run_client "$WORK_DIR/openssl.client.log" \
            "$OPENSSL_CLIENT" 127.0.0.1 "$TLS_SERVER_PORT" /e2e "$E2E_TOKEN" tls13 || ok=0
    fi
    if ((ok)); then
        run_until_attached "$ops" "$GO_CLIENT" "Go TLS" \
            run_client "$WORK_DIR/go.client.log" \
            "$GO_CLIENT" --url "$TLS_SERVER_URL" --insecure --tls-version 1.3 --expect "$E2E_TOKEN" || ok=0
    fi
    sleep 1
    stop_capture || ok=0
    stop_packet_capture
    ((ok)) || return 1

    assert_no_capture_errors "$capture_log" || return 1
    assert_output_isolation "$operational_log" "$keylog_file" "$E2E_TOKEN" || return 1
    assert_file_not_contains "$operational_log" "CLIENT_RANDOM " "TLS secret in operational log" || return 1
    attached_in "$ops" "$WORK_DIR/helpers/tls_server" || {
        log_error "initial scan did not attach the running Go TLS fixture server"
        return 1
    }
    assert_keylog "$keylog_file" || return 1
    grep -Eq '^(CLIENT|SERVER)_(HANDSHAKE_)?TRAFFIC_SECRET' "$keylog_file" || {
        log_error "no TLS 1.3 traffic secret was captured"
        return 1
    }
    # The server was attached before the first connection, so the first TLS
    # stream must decrypt with the host-wide key log.
    assert_tls_plaintext_preview \
        "$packet_file" "$keylog_file" "$E2E_TOKEN" "linux/monitor/discovery" 0
}

# run_client <output> <command...> runs one fixture request and checks the
# response token.
run_client() {
    local output="$1"
    shift
    timeout 15 "$@" >>"$output" 2>&1 || return 1
    assert_file_contains "$output" "$E2E_TOKEN" "fixture response"
}

case_rejects_other_modes() {
    local output="$WORK_DIR/monitor-invalid-mode.log" mode
    for mode in text pcapng; do
        if "$ECAPTURE_BINARY" monitor --model "$mode" --keylogfile "$WORK_DIR/x.keys" >"$output" 2>&1; then
            log_error "monitor accepted --model $mode"
            return 1
        fi
        assert_file_contains "$output" "supports keylog/key only" "monitor $mode rejection" || return 1
    done
    if "$ECAPTURE_BINARY" monitor >"$output" 2>&1; then
        log_error "monitor started without --keylogfile"
        return 1
    fi
    assert_file_contains "$output" "requires --keylogfile" "monitor missing keylog rejection"
}

main() {
    setup_linux_suite monitor
    build_go_client
    build_openssl_client

    run_case "linux/monitor/rejects-other-modes" case_rejects_other_modes
    run_case "linux/monitor/discovery-openssl-gotls" case_discovery

    print_summary "Linux monitor E2E"
}

main "$@"
