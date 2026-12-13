#!/usr/bin/env bash
# OpenSSL TLS probe E2E tests for supported Ubuntu and Debian hosts.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/e2e/linux/common.sh
source "$SCRIPT_DIR/common.sh"

OPENSSL_CLIENT=""
SYSTEM_OPENSSL_CLIENT=""
OPENSSL_LIB=""
SYSTEM_OPENSSL_LIB=""
HOOKLESS_OPENSSL_LIB=""
SINGLE_LIBRARY_SEGMENT_COPIES=""
DTLS_PEERS=""

build_openssl_client() {
    OPENSSL_CLIENT="$WORK_DIR/helpers/openssl_client"
    SYSTEM_OPENSSL_CLIENT="$WORK_DIR/helpers/openssl_system_client"
    cc -O2 -Wall -Wextra -Werror \
        -o "$SYSTEM_OPENSSL_CLIENT" "$E2E_DIR/fixtures/c/openssl_client.c" -lssl -lcrypto
    local system_lib system_crypto fixture_lib_dir="$WORK_DIR/helpers/openssl-lib"
    system_lib="$(resolve_linked_library "$SYSTEM_OPENSSL_CLIENT" 'libssl[.]so')"
    SYSTEM_OPENSSL_LIB="$system_lib"
    # Uprobes follow the library inode, even across network namespaces. Keep the
    # same library version while excluding unrelated services on shared runners.
    mkdir -p "$fixture_lib_dir"
    OPENSSL_LIB="$fixture_lib_dir/$(basename "$system_lib")"
    cp -L -- "$system_lib" "$OPENSSL_LIB"
    # Version detection reads the matching libcrypto beside libssl.
    system_crypto="$(resolve_linked_library "$SYSTEM_OPENSSL_CLIENT" 'libcrypto[.]so')"
    cp -L -- "$system_crypto" "$fixture_lib_dir/$(basename "$system_crypto")"
    # libcrypto carries the same version string as libssl but none of its
    # functions: it is detected as the same release and no probe attaches.
    mkdir -p "$WORK_DIR/helpers/openssl-hookless"
    HOOKLESS_OPENSSL_LIB="$WORK_DIR/helpers/openssl-hookless/$(basename "$system_crypto")"
    cp -L -- "$system_crypto" "$HOOKLESS_OPENSSL_LIB"
    cc -O2 -Wall -Wextra -Werror -Wl,-rpath,"$fixture_lib_dir" \
        -o "$OPENSSL_CLIENT" "$E2E_DIR/fixtures/c/openssl_client.c" -lssl -lcrypto
    [[ "$(resolve_linked_library "$OPENSSL_CLIENT" 'libssl[.]so')" == "$OPENSSL_LIB" ]] || {
        log_error "OpenSSL fixture did not load its private library"
        return 1
    }
    if [[ "$OPENSSL_LIB" -ef "$SYSTEM_OPENSSL_LIB" ]]; then
        log_error "The private and system OpenSSL libraries are the same file"
        return 1
    fi
    if mode_enabled text; then
        require_command python3 || return 1
        DTLS_PEERS="$WORK_DIR/helpers/dtls_peers"
        cc -O2 -Wall -Wextra -Werror -pthread -Wl,-rpath,"$fixture_lib_dir" \
            -o "$DTLS_PEERS" "$E2E_DIR/fixtures/c/dtls_peers.c" -lssl -lcrypto
        [[ "$(resolve_linked_library "$DTLS_PEERS" 'libssl[.]so')" == "$OPENSSL_LIB" ]] || {
            log_error "DTLS fixture did not load its private library"
            return 1
        }
    fi
    log_info "OpenSSL fixture library: $OPENSSL_LIB"
}

run_openssl_request() {
    local tls_version="$1"
    local output_file="$2"
    if [[ -n "${3:-}" ]]; then
        timeout 15 "$WORK_DIR/helpers/ecaptureq_assert" --exec --pid-file "$3" -- \
            "$OPENSSL_CLIENT" 127.0.0.1 "$TLS_SERVER_PORT" /e2e "$E2E_TOKEN" "$tls_version" >"$output_file" 2>&1
    else
        timeout 15 "$OPENSSL_CLIENT" 127.0.0.1 "$TLS_SERVER_PORT" /e2e "$E2E_TOKEN" "$tls_version" >"$output_file" 2>&1
    fi
    assert_file_contains "$output_file" "$E2E_TOKEN" "OpenSSL fixture response"
}

run_openssl_burst() {
    local client_log="$1"
    local requests=256
    local concurrency=64
    local request pid failures=0
    local -a pids=()

    : >"$client_log"
    for ((request = 1; request <= requests; request++)); do
        timeout 15 "$OPENSSL_CLIENT" 127.0.0.1 "$TLS_SERVER_PORT" /e2e "$E2E_TOKEN" tls13 \
            >/dev/null 2>>"$client_log" &
        pids+=("$!")

        if ((${#pids[@]} == concurrency || request == requests)); then
            for pid in "${pids[@]}"; do
                if ! wait "$pid"; then
                    failures=$((failures + 1))
                fi
            done
            pids=()
        fi
    done

    if ((failures > 0)); then
        log_error "$failures of $requests OpenSSL burst requests failed"
        tail -n 80 "$client_log" >&2 || true
        return 1
    fi
}

case_invalid_output_combinations() {
    local output="$WORK_DIR/invalid-output.log" old
    for old in listen eventaddr logaddr ecaptureq eventroratesize eventroratetime; do
        if "$ECAPTURE_BINARY" tls --libssl "$OPENSSL_LIB" --"$old" invalid >"$output" 2>&1; then
            log_error "Removed CLI option $old unexpectedly succeeded"
            return 1
        fi
        assert_file_contains "$output" "unknown flag" "removed CLI parameter rejection" || return 1
    done
    if "$ECAPTURE_BINARY" tls --libssl "$OPENSSL_LIB" --model text \
        --output udp://127.0.0.1:9000 >"$output" 2>&1; then
        log_error "Unsupported output scheme unexpectedly succeeded"
        return 1
    fi
    assert_file_contains "$output" "unsupported --output" "unsupported scheme rejection" || return 1
    if "$ECAPTURE_BINARY" tls --libssl "$OPENSSL_LIB" --model pcapng --ifname lo \
        --output "$WORK_DIR/collision.pcapng" --pcapfile "$WORK_DIR/collision.pcapng" >"$output" 2>&1; then
        log_error "JSON output and native artifact collision unexpectedly succeeded"
        return 1
    fi
    assert_file_contains "$output" "different files" "native artifact collision rejection"
}

case_text() {
    local capture_log="$WORK_DIR/text.ecapture.log"
    local operational_log="$WORK_DIR/text.operational.log"
    local event_file="$WORK_DIR/text.events.log"
    local client_log="$WORK_DIR/text.client.log"
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model text --text-source hook \
        --output "$operational_log.logs.jsonl" --output "$event_file.events.jsonl" || return 1
    # A successful request through the system library must not enter this probe.
    local unrelated="UNRELATED_${E2E_TOKEN}"
    if ! timeout 15 "$SYSTEM_OPENSSL_CLIENT" 127.0.0.1 "$TLS_SERVER_PORT" \
        "/e2e?source=$unrelated" "$E2E_TOKEN" tls13 >"$WORK_DIR/system-client.log" 2>&1; then
        stop_capture
        return 1
    fi
    if ! run_openssl_request tls13 "$client_log"; then
        stop_capture
        return 1
    fi
    sleep 1
    stop_capture

    assert_no_capture_errors "$capture_log" || return 1
    assert_no_capture_errors "$operational_log" || return 1
    assert_file_contains "$event_file" "$E2E_TOKEN" "captured OpenSSL plaintext" || return 1
    assert_file_not_contains "$event_file" "$unrelated" "unrelated system-library capture" || return 1
    if ! grep -Eq '^\[[^]]+\] PID:[0-9]+.* FD:[0-9]+ Tuple:' "$event_file"; then
        log_error "OpenSSL plaintext was not enriched with connection metadata"
        return 1
    fi
    if grep -Eq '^PID:[0-9]+, Comm:.*Tuple:' "$event_file"; then
        log_error "OpenSSL connection metadata was emitted as a standalone text event"
        return 1
    fi
    assert_output_isolation "$operational_log" "$event_file" "$E2E_TOKEN" || return 1
    print_plaintext_preview "$event_file" "$E2E_TOKEN" "linux/tls/text"
}

case_keylog() {
    local capture_log="$WORK_DIR/keylog.ecapture.log"
    local operational_log="$WORK_DIR/keylog.operational.log"
    local keylog_file="$WORK_DIR/openssl.keys.log"
    local packet_file="$WORK_DIR/openssl.keylog.pcapng"
    local packet_log="$WORK_DIR/openssl.keylog.tshark-capture.log"
    start_packet_capture lo "tcp port $TLS_SERVER_PORT" "$packet_file" "$packet_log" || return 1
    if ! start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model keylog \
        --output "$operational_log.logs.jsonl" --keylogfile "$keylog_file"; then
        stop_packet_capture
        return 1
    fi
    if ! run_openssl_request tls12 "$WORK_DIR/keylog.tls12.client.log" || \
       ! run_openssl_request tls13 "$WORK_DIR/keylog.tls13.client.log"; then
        stop_capture
        stop_packet_capture
        return 1
    fi
    sleep 1
    stop_capture
    stop_packet_capture

    assert_no_capture_errors "$capture_log" || return 1
    assert_output_isolation "$operational_log" "$keylog_file" "$E2E_TOKEN" || return 1
    assert_file_not_contains "$operational_log" "CLIENT_RANDOM " "TLS secret in operational log" || return 1
    assert_keylog "$keylog_file" || return 1
    grep -Eq '^CLIENT_RANDOM ' "$keylog_file" || {
        log_error "OpenSSL TLS 1.2 CLIENT_RANDOM was not captured"
        return 1
    }
    grep -Eq '^(CLIENT|SERVER)_(HANDSHAKE_)?TRAFFIC_SECRET' "$keylog_file" || {
        log_error "OpenSSL TLS 1.3 traffic secret was not captured"
        return 1
    }
    assert_tls_plaintext_preview \
        "$packet_file" "$keylog_file" "$E2E_TOKEN" "linux/tls/keylog"
}

run_quic_keylog_cases() {
    local enabled offered suite
    # Check the headers used to build the private server, including no-quic builds.
    enabled=$(cc -E -P -x c - <<'EOF' | tail -n 1
#include <openssl/ssl.h>
#if OPENSSL_VERSION_NUMBER >= 0x30500000L && !defined(OPENSSL_NO_QUIC)
yes
#else
no
#endif
EOF
    ) || return 1
    if [[ "$enabled" == no ]]; then
        log_info "Skipping native QUIC keylog cases (require OpenSSL 3.5+ with QUIC)"
        return 0
    fi
    local server="$WORK_DIR/helpers/openssl_quic_server"
    cc -O2 -Wall -Wextra -Werror -Wl,-rpath,"${OPENSSL_LIB%/*}" \
        -o "$server" "$E2E_DIR/fixtures/c/openssl_quic_server.c" -lssl -lcrypto || return 1
    local cli_lib
    cli_lib=$(resolve_linked_library "$(command -v openssl)" 'libssl[.]so') || return 1
    if [[ "$(resolve_linked_library "$server" 'libssl[.]so')" != "$OPENSSL_LIB" || "$cli_lib" -ef "$OPENSSL_LIB" ]]; then
        log_error "QUIC fixture requires a private server library and a separate system client library"
        return 1
    fi
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
        -keyout "$WORK_DIR/quic.key" -out "$WORK_DIR/quic.crt" >"$WORK_DIR/quic-cert.log" 2>&1 || return 1
    local suites=(TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256)
    offered=$(IFS=:; openssl ciphers -s -tls1_3 -ciphersuites "${suites[*]}") || return 1
    for suite in "${suites[@]}"; do
        if [[ ":${offered}:" == *":${suite}:"* ]]; then
            run_case "linux/tls/keylog-quic-$suite" case_quic_keylog "$server" "$suite"
        else
            log_info "Skipping native QUIC keylog $suite (disabled in this OpenSSL configuration)"
        fi
    done
}

case_quic_keylog() (
    local server="$1" suite="$2" prefix="$WORK_DIR/quic-$2" pid="" port keys hexlen=64
    unset SSLKEYLOGFILE
    "$server" "$WORK_DIR/quic.crt" "$WORK_DIR/quic.key" "$E2E_TOKEN" >"$prefix.port" 2>"$prefix.server.log" &
    pid=$!
    trap 'stop_capture || true; stop_packet_capture; if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi' EXIT
    wait_for_receiver_ready "$prefix.port" "$pid" || return 1
    read -r port <"$prefix.port" || return 1
    start_packet_capture lo "udp port $port" "$prefix.pcapng" "$prefix.packet.log" || return 1
    start_capture "$prefix.capture.log" tls --libssl "$OPENSSL_LIB" --model keylog \
        --keylogfile "$prefix.keys" --output "$prefix.logs.jsonl" || return 1
    if ! timeout 15 openssl s_client -quic -quiet -ign_eof -alpn ecapture-e2e -ciphersuites "$suite" \
        -connect "127.0.0.1:$port" -servername localhost -CAfile "$WORK_DIR/quic.crt" -verify_return_error \
        <<<"${E2E_TOKEN}_REQ" >"$prefix.client.txt" 2>"$prefix.client.log"; then
        log_error "OpenSSL QUIC client failed for $suite"
        return 1
    fi
    wait "$pid" || return 1
    pid=""
    assert_file_contains "$prefix.client.txt" "${E2E_TOKEN}_RESP" "QUIC server response" || return 1
    stop_capture || return 1
    stop_packet_capture
    assert_no_capture_errors "$prefix.capture.log" || return 1
    assert_keylog "$prefix.keys" || return 1

    [[ "$suite" == *_SHA384 ]] && hexlen=96
    awk -v n="$hexlen" '
        /^(CLIENT|SERVER)_(HANDSHAKE_TRAFFIC_SECRET|TRAFFIC_SECRET_0) / {
            if (random != "" && random != $2 || length($3) != n) bad = 1
            random = $2
            seen[$1] = 1
        }
        END { exit (bad || length(seen) != 4) }
    ' "$prefix.keys" || { log_error "Incomplete or inconsistent QUIC keylog for $suite"; return 1; }
    if ! tshark -n -r "$prefix.pcapng" -d "udp.port==$port,quic" -o "tls.keylog_file:$prefix.keys" \
        -Y 'quic && tls.handshake.type == 20' -T fields -e udp.srcport -e udp.dstport 2>"$prefix.finished.log" |
        awk -v port="$port" '$1 == port { server = 1 } $2 == port { client = 1 } END { exit !(server && client) }'; then
        log_error "Could not decrypt both QUIC handshake Finished messages for $suite"
        return 1
    fi
    # Wireshark reads the same independent UDP capture for both controls.
    for keys in "" "$prefix.keys"; do
        tshark -n -r "$prefix.pcapng" -d "udp.port==$port,quic" -o "tls.keylog_file:$keys" \
            -q -z follow,quic,ascii,0,0 >"$prefix.follow" 2>"$prefix.tshark.log" || return 1
        if [[ -z "$keys" ]]; then
            if grep -Fq -- "$E2E_TOKEN" "$prefix.follow"; then
                log_error "QUIC fixture plaintext was visible without the eCapture keylog"
                return 1
            fi
        else
            assert_file_contains "$prefix.follow" "${E2E_TOKEN}_REQ" "decrypted QUIC request" || return 1
            assert_file_contains "$prefix.follow" "${E2E_TOKEN}_RESP" "decrypted QUIC response" || return 1
        fi
    done
)

case_pcapng() {
    local capture_log="$WORK_DIR/pcapng.ecapture.log"
    local operational_log="$WORK_DIR/pcapng.operational.log"
    local pcap_file="$WORK_DIR/openssl.pcapng"
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model pcapng \
        --output "$operational_log.logs.jsonl" --ifname lo --pcapfile "$pcap_file" \
        --keylogfile= "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_openssl_request tls13 "$WORK_DIR/pcapng.client.log"; then
        stop_capture
        return 1
    fi
    sleep 2
    stop_capture

    assert_no_capture_errors "$capture_log" || return 1
    assert_output_isolation "$operational_log" "$pcap_file" "$E2E_TOKEN" || return 1
    assert_pcapng "$pcap_file" || return 1
    assert_pcapng_plaintext_preview \
        "$pcap_file" "$E2E_TOKEN" "linux/tls/pcapng"
}

case_text_pcapng() {
    local capture_log="$WORK_DIR/decrypt.ecapture.log"
    local operational_log="$WORK_DIR/decrypt.operational.log"
    local event_file="$WORK_DIR/decrypt.events.log"
    local pcap_file="$WORK_DIR/decrypt.pcapng"
    local typed_log="$WORK_DIR/decrypt.ecaptureq.log"
    local port=$((30000 + RANDOM % 20000))
    local endpoint="ws://127.0.0.1:${port}/"
    "$WORK_DIR/helpers/ecaptureq_assert" --server "$endpoint" --ready-file "$typed_log.ready" --format text --sensitive \
        --token "$E2E_TOKEN" --args-token "$E2E_TOKEN" --pid-file "$WORK_DIR/decrypt.client.pid" \
        --tls-metadata="${E2E_REQUIRE_TLS_METADATA:-false}" >"$typed_log" 2>&1 &
    local typed_pid=$!
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model text \
        --output "$operational_log.logs.jsonl" --output "$event_file.events.jsonl" --ifname lo \
        --pcapfile "$pcap_file" --stream-listen "$endpoint" "tcp port $TLS_SERVER_PORT" || {
        kill -TERM "$typed_pid" 2>/dev/null || true
        wait "$typed_pid" 2>/dev/null || true
        return 1
    }
    wait_for_receiver_ready "$typed_log.ready" "$typed_pid" || return 1
    if ! run_openssl_request tls13 "$WORK_DIR/decrypt.client.log" "$WORK_DIR/decrypt.client.pid"; then
        stop_capture
        kill -TERM "$typed_pid" 2>/dev/null || true
        wait "$typed_pid" 2>/dev/null || true
        return 1
    fi
    if ! wait_for_file_contains "$event_file" "$E2E_TOKEN" "live decrypted HTTP response"; then
        stop_capture
        kill -TERM "$typed_pid" 2>/dev/null || true
        wait "$typed_pid" 2>/dev/null || true
        return 1
    fi
    if ! run_openssl_request tls12 "$WORK_DIR/decrypt.tls12.client.log"; then
        stop_capture
        kill -TERM "$typed_pid" 2>/dev/null || true
        wait "$typed_pid" 2>/dev/null || true
        return 1
    fi
    local typed_status=0
    wait "$typed_pid" || typed_status=$?
    sleep 2
    stop_capture
    if ((typed_status != 0)); then
        log_error "Strict decrypted eCaptureQ client failed"
        # Only fixture diagnostics are public; never dump captured events/argv.
        grep '^ECAPTUREQ_ASSERTION: ' "$typed_log" | tail -n 10 >&2 || true
        return 1
    fi
    assert_file_contains "$typed_log" \
        "PROCESS_LOG=1 EVENT=1 FORMAT=CAPTURE_FORMAT_TEXT METADATA=1" \
        "typed decrypted event result" || return 1
    assert_no_capture_errors "$capture_log" || return 1
    assert_file_contains "$event_file" "$E2E_TOKEN" "decrypted HTTP response" || return 1
    grep -Eq 'http/(1\.1|2) request .*host="[^"]+"' "$event_file" || return 1
    grep -Eq 'http/(1\.1|2) response .*host="[^"]+"' "$event_file" || return 1
    assert_output_isolation "$operational_log" "$event_file" "$E2E_TOKEN" || return 1
    assert_file_not_contains "$operational_log" "CLIENT_RANDOM " "TLS secret in operational log" || return 1
    assert_pcapng "$pcap_file" || return 1
    assert_http_event_timestamps_current "$event_file" "linux/tls/text-pcapng" || return 1
    assert_pcapng_plaintext_preview "$pcap_file" "$E2E_TOKEN" "linux/tls/text-pcapng" || return 1
}

# One request through the private library and one through the system library:
# two different files, one capture. Each request carries its own marker.
run_two_library_requests() {
    local prefix="$1" source
    for source in private system; do
        local client="$OPENSSL_CLIENT"
        [[ "$source" == system ]] && client="$SYSTEM_OPENSSL_CLIENT"
        if ! timeout 15 "$client" 127.0.0.1 "$TLS_SERVER_PORT" \
            "/e2e?source=${source}_${E2E_TOKEN}" "$E2E_TOKEN" tls13 >"$prefix.$source.client.log" 2>&1; then
            log_error "OpenSSL fixture request through the $source library failed"
            return 1
        fi
        assert_file_contains "$prefix.$source.client.log" "$E2E_TOKEN" \
            "OpenSSL fixture response through the $source library" || return 1
    done
}

# How many times a capture holds each TCP payload segment, as the distinct
# counts found. Loopback delivers a packet to both TC hooks, so the expected
# value is whatever a single-library capture of the same traffic records.
payload_segment_copies() {
    tshark -n -r "$1" -Y 'tcp.len > 0' -T fields \
        -e tcp.stream -e tcp.srcport -e tcp.seq_raw -e tcp.len 2>/dev/null |
        sort | uniq -c | awk '{print $1}' | sort -u | paste -sd, -
}

# Both connections decrypt from the capture's own secrets, each one is in the
# capture exactly once, and packets are recorded as often as with one library.
assert_two_library_pcapng() {
    local pcap_file="$1" label="$2" expected_copies="$3" hellos copies
    assert_pcapng "$pcap_file" || return 1
    hellos="$(tshark -n -r "$pcap_file" -Y 'tls.handshake.type == 1' -T fields -e tcp.stream 2>/dev/null | sort -u | wc -l)"
    if [[ "$hellos" != 2 ]]; then
        log_error "Expected 2 TLS connections in $label, found $hellos"
        return 1
    fi
    hellos="$(tshark -n -r "$pcap_file" -Y 'tls.handshake.type == 1' 2>/dev/null | wc -l)"
    if [[ "$hellos" != 2 ]]; then
        log_error "Expected 2 ClientHello packets in $label, found $hellos"
        return 1
    fi
    copies="$(payload_segment_copies "$pcap_file")"
    if [[ -z "$expected_copies" || "$copies" != "$expected_copies" ]]; then
        log_error "Payload segments are captured $copies time(s) in $label; a single library records $expected_copies"
        return 1
    fi
    assert_pcapng_plaintext_preview "$pcap_file" "source=private_${E2E_TOKEN}" "$label/private-library" 0 || return 1
    assert_pcapng_plaintext_preview "$pcap_file" "source=system_${E2E_TOKEN}" "$label/system-library" 1 || return 1
}

assert_two_library_text() {
    local event_file="$1" source kind count
    for source in private system; do
        count="$(grep -Fc -- "GET /e2e?source=${source}_${E2E_TOKEN} " "$event_file" || true)"
        if [[ "$count" != 1 ]]; then
            log_error "Expected 1 decoded request through the $source library, found $count"
            return 1
        fi
    done
    for kind in request response; do
        count="$(grep -Ec "^\[[^]]+\] http/(1\.1|2) $kind " "$event_file" || true)"
        if [[ "$count" != 2 ]]; then
            log_error "Expected 2 decoded HTTP $kind events, found $count"
            return 1
        fi
    done
}

# Record one request through one library, as the reference for how often a
# packet appears in a capture of this interface.
single_library_segment_copies() {
    local prefix="$1"
    start_capture "$prefix.ecapture.log" tls --libssl "$OPENSSL_LIB" --model pcapng \
        --output "$prefix.operational.log.logs.jsonl" --ifname lo --pcapfile "$prefix.pcapng" \
        --keylogfile= "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_openssl_request tls13 "$prefix.client.log"; then
        stop_capture
        return 1
    fi
    sleep 2
    stop_capture || return 1
    SINGLE_LIBRARY_SEGMENT_COPIES="$(payload_segment_copies "$prefix.pcapng")"
    log_info "Copies of each payload segment in a single-library capture: $SINGLE_LIBRARY_SEGMENT_COPIES"
    [[ -n "$SINGLE_LIBRARY_SEGMENT_COPIES" ]]
}

case_multi_libssl_text_pcapng() {
    local capture_log="$WORK_DIR/multi-text.ecapture.log"
    local operational_log="$WORK_DIR/multi-text.operational.log"
    local event_file="$WORK_DIR/multi-text.events.log"
    local pcap_file="$WORK_DIR/multi-text.pcapng"
    single_library_segment_copies "$WORK_DIR/multi-text.single" || return 1
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --libssl "$SYSTEM_OPENSSL_LIB" --model text \
        --output "$operational_log.logs.jsonl" --output "$event_file.events.jsonl" --ifname lo \
        --pcapfile "$pcap_file" "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_two_library_requests "$WORK_DIR/multi-text" ||
        ! wait_for_file_contains "$event_file" "source=system_${E2E_TOKEN}" "decrypted system-library request"; then
        stop_capture
        return 1
    fi
    sleep 2
    stop_capture

    assert_no_capture_errors "$capture_log" || return 1
    assert_two_library_text "$event_file" || return 1
    assert_output_isolation "$operational_log" "$event_file" "$E2E_TOKEN" || return 1
    assert_two_library_pcapng "$pcap_file" "linux/tls/multi-libssl-text-pcapng" "$SINGLE_LIBRARY_SEGMENT_COPIES"
}

case_multi_libssl_pcapng() {
    local capture_log="$WORK_DIR/multi-pcapng.ecapture.log"
    local operational_log="$WORK_DIR/multi-pcapng.operational.log"
    local pcap_file="$WORK_DIR/multi-pcapng.pcapng"
    single_library_segment_copies "$WORK_DIR/multi-pcapng.single" || return 1
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --libssl "$SYSTEM_OPENSSL_LIB" --model pcapng \
        --output "$operational_log.logs.jsonl" --ifname lo --pcapfile "$pcap_file" \
        --keylogfile= "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_two_library_requests "$WORK_DIR/multi-pcapng"; then
        stop_capture
        return 1
    fi
    sleep 2
    stop_capture

    assert_no_capture_errors "$capture_log" || return 1
    assert_output_isolation "$operational_log" "$pcap_file" "$E2E_TOKEN" || return 1
    assert_two_library_pcapng "$pcap_file" "linux/tls/multi-libssl-pcapng" "$SINGLE_LIBRARY_SEGMENT_COPIES"
}

# File descriptors of the capture process that hold kernel BPF objects or the
# perf events that attach them.
bpf_fd_census() {
    local pid="$1" fd count=0
    for fd in "/proc/$pid/fd"/*; do
        case "$(readlink "$fd" 2>/dev/null || true)" in
        anon_inode:bpf* | 'anon_inode:[perf_event]') count=$((count + 1)) ;;
        esac
    done
    printf '%s\n' "$count"
}

tc_filter_state() {
    tc filter show dev lo ingress
    tc filter show dev lo egress
}

# The second library is detected like the first but has none of the hooked
# functions, so the start fails after the probes of the first library, the
# packet capture and the outputs were set up. All of that must be released.
case_multi_libssl_start_failure() {
    require_command tc || return 1
    local capture_log="$WORK_DIR/multi-fail.ecapture.log"
    local operational_log="$WORK_DIR/multi-fail.operational.log"
    local event_file="$WORK_DIR/multi-fail.events.log"
    local pcap_file="$WORK_DIR/multi-fail.pcapng"
    local failure="in $HOOKLESS_OPENSSL_LIB: symbol not found"
    local tc_before status=0
    single_library_segment_copies "$WORK_DIR/multi-fail.single" || return 1
    tc_before="$(tc_filter_state)"

    # A process that cannot start exits with an error and leaves no TC filter.
    timeout 60 "$ECAPTURE_BINARY" tls --libssl "$OPENSSL_LIB" --libssl "$HOOKLESS_OPENSSL_LIB" --model pcapng \
        --ifname lo --pcapfile "$WORK_DIR/multi-fail.start.pcapng" --keylogfile= \
        "tcp port $TLS_SERVER_PORT" >"$WORK_DIR/multi-fail.start.log" 2>&1 || status=$?
    if ((status == 0 || status == 124)); then
        log_error "Capture with a library that has no hook did not fail (exit=$status)"
        return 1
    fi
    assert_file_contains "$WORK_DIR/multi-fail.start.log" "probe start failed" "start failure" || return 1
    assert_file_contains "$WORK_DIR/multi-fail.start.log" "$failure" "start failure naming the library" || return 1
    if [[ "$(tc_filter_state)" != "$tc_before" ]]; then
        log_error "The failed start left TC filters on lo"
        return 1
    fi

    # A reload that cannot start restores the running capture in the same
    # process: it must hold no more BPF objects than before the reload.
    local port=$((30000 + RANDOM % 20000))
    local request_body="$WORK_DIR/multi-fail.request.json" response_body="$WORK_DIR/multi-fail.response.json"
    local census_before census_after
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --libssl "$SYSTEM_OPENSSL_LIB" --model text \
        --config-listen "127.0.0.1:$port" \
        --output "$operational_log.logs.jsonl" --output "$event_file.events.jsonl" --ifname lo \
        --pcapfile "$pcap_file" "tcp port $TLS_SERVER_PORT" || return 1
    census_before="$(bpf_fd_census "$CAPTURE_PID")"
    printf '{"opensslpaths":["%s","%s"],"capturemode":"text","text_source":"pcapng","ifname":"lo","pcapfile":"%s","pcapfilter":"tcp port %s"}\n' \
        "$OPENSSL_LIB" "$HOOKLESS_OPENSSL_LIB" "$pcap_file" "$TLS_SERVER_PORT" >"$request_body"
    if ! post_config_update "http://127.0.0.1:$port/tls" "$request_body" "$response_body" 0; then
        stop_capture
        return 1
    fi
    census_after="$(bpf_fd_census "$CAPTURE_PID")"
    log_info "BPF file descriptors: $census_before before the failed reload, $census_after after"
    if ((census_before == 0)) || [[ "$census_after" != "$census_before" ]]; then
        log_error "BPF file descriptors changed across the failed reload: $census_before before, $census_after after"
        stop_capture
        return 1
    fi
    if ! run_two_library_requests "$WORK_DIR/multi-fail" ||
        ! wait_for_file_contains "$event_file" "source=system_${E2E_TOKEN}" "decrypted request after the failed reload"; then
        stop_capture
        return 1
    fi
    sleep 2
    stop_capture

    assert_file_contains "$capture_log" "$failure" "reload failure naming the library" || return 1
    assert_file_contains "$capture_log" "previous generation restored" "restored generation" || return 1
    assert_two_library_text "$event_file" || return 1
    assert_two_library_pcapng "$pcap_file" "linux/tls/multi-libssl-start-failure" "$SINGLE_LIBRARY_SEGMENT_COPIES" || return 1
    if [[ "$(tc_filter_state)" != "$tc_before" ]]; then
        log_error "The capture left TC filters on lo"
        return 1
    fi
}

case_text_key_update() {
    local suite="$1"
    local prefix="$WORK_DIR/key-update-${suite}"
    start_capture "$prefix.capture.log" tls --libssl "$OPENSSL_LIB" --model text --text-source pcapng \
        --output "$prefix.events.log.events.jsonl" --output "$prefix.operational.log.logs.jsonl" --ifname lo \
        --pcapfile "$prefix.pcapng" "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_openssl_request "tls13-keyupdate-$suite" "$prefix.client.log" ||
        ! wait_for_file_contains "$prefix.events.log" "$E2E_TOKEN" "live HTTP response after TLS KeyUpdate"; then
        stop_capture
        return 1
    fi
    stop_capture
    assert_file_contains "$prefix.client.log" "KEY_UPDATE sent=1 received=1" "bidirectional TLS KeyUpdate" || return 1
    assert_no_capture_errors "$prefix.capture.log" || return 1
    # Key updates report normal progress; all other diagnostics remain failures.
    if grep 'decrypt diagnostic' "$prefix.operational.log" |
        grep -Ev '"reason":"(key_update|key_update_requested)"'; then
        log_error "Unexpected TLS KeyUpdate decryption diagnostic"
        return 1
    fi
    assert_output_isolation "$prefix.operational.log" "$prefix.events.log" "$E2E_TOKEN" || return 1
    assert_pcapng "$prefix.pcapng" || return 1
    assert_pcapng_plaintext_preview "$prefix.pcapng" "$E2E_TOKEN" "linux/tls/key-update-$suite"
}

case_text_dtls() {
    local suite="$1"
    local prefix="$WORK_DIR/dtls-${suite}"
    local cert="$WORK_DIR/dtls.crt" key="$WORK_DIR/dtls.key"
    require_command openssl || return 1
    if [[ ! -f "$cert" ]]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
            -keyout "$key" -out "$cert" >"$WORK_DIR/dtls-cert.log" 2>&1 || return 1
    fi
    start_capture "$prefix.capture.log" tls --libssl "$OPENSSL_LIB" --model text --text-source pcapng \
        --text-udp-protocol dtls --output "$prefix.events.log.events.jsonl" --output "$prefix.operational.log.logs.jsonl" \
        --ifname lo --pcapfile "$prefix.pcapng" 'udp and host 127.0.0.1' || return 1
    local last_hex
    last_hex="$(printf '\000\377%s_SERVER_3\n' "$E2E_TOKEN" | od -An -v -tx1 | tr -d ' \n')"
    if ! timeout 20 "$DTLS_PEERS" "$cert" "$key" "$E2E_TOKEN" "$suite" >"$prefix.client.log" 2>&1 ||
        ! wait_for_file_contains "$prefix.events.log" "$last_hex" "live DTLS binary response"; then
        stop_capture
        return 1
    fi
    # This assertion runs before stop_capture: EOF cannot release delayed output.
    local status=0
    python3 - "$prefix.events.log" "$E2E_TOKEN" <<'PY_DTLS' || status=$?
import json
import re
import sys
from collections import Counter
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()
messages, identities, connections = [], set(), set()
for index, header in enumerate(lines):
    if not re.search(r"\] dtls (client_to_server|server_to_client) ", header):
        continue
    metadata = json.loads(header.split(" metadata=", 1)[1])
    assert metadata["kind"] == "datagram" and metadata["epoch"] == 1, metadata
    assert not {"offset", "end", "stream_id"}.intersection(metadata), metadata
    direction = "CLIENT" if " dtls client_to_server " in header else "SERVER"
    payload = bytes.fromhex(lines[index + 1])
    assert len(payload) == int(re.search(r" length=(\d+) ", header)[1]), header
    identity = (direction, metadata["epoch"], metadata["sequence"])
    assert identity not in identities, identity
    identities.add(identity)
    connections.add(re.search(r' connection="([^"]+)"', header)[1])
    messages.append((direction, payload))
expected = [(direction, b"\x00\xff" + f"{sys.argv[2]}_{direction}_{i}\n".encode())
            for direction in ("CLIENT", "SERVER") for i in range(4)]
assert Counter(messages) == Counter(expected), "missing, duplicated or incorrect DTLS data"
assert len(connections) == 1, "DTLS tuple split into multiple connections"
print("LIVE_DTLS_MESSAGES=8 DIRECTIONS=2 EPOCH=1 EXACT_BYTES=1")
PY_DTLS
    stop_capture
    ((status == 0)) || return "$status"
    assert_no_capture_errors "$prefix.capture.log" || return 1
    assert_file_not_contains "$prefix.operational.log" "decrypt diagnostic" "DTLS decryption failure" || return 1
    assert_output_isolation "$prefix.operational.log" "$prefix.events.log" "$E2E_TOKEN" || return 1
    assert_file_contains "$prefix.client.log" "sent=4 received=4 reset=1" "DTLS peer exchange and SSL reset" || return 1
    assert_pcapng "$prefix.pcapng"
}

case_text_stream() {
    local transport="$1"
    local capture_log="$WORK_DIR/text-${transport}.ecapture.log"
    local operational_log="$WORK_DIR/text-${transport}.operational.log"
    local event_file="$WORK_DIR/text-${transport}.events.log"
    start_output_receiver "$transport" "$event_file" || return 1
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model text --text-source hook \
        --output "$operational_log.logs.jsonl" --"$OUTPUT_RECEIVER_FLAG" "$OUTPUT_RECEIVER_URI" || {
        stop_output_receiver || true
        return 1
    }
    run_openssl_request tls13 "$WORK_DIR/text-${transport}.client.log" || {
        stop_capture
        stop_output_receiver || true
        return 1
    }
    sleep 1
    stop_capture
    stop_output_receiver || return 1
    assert_no_capture_errors "$capture_log" || return 1
    assert_file_contains "$event_file" "$E2E_TOKEN" "${transport} text output" || return 1
    assert_output_isolation "$operational_log" "$event_file" "$E2E_TOKEN" || return 1
    print_plaintext_preview "$event_file" "$E2E_TOKEN" "linux/tls/text-${transport}"
}

case_text_stdout() {
    local destination="${1:-stdout}"
    local capture_log="$WORK_DIR/text-${destination}.ecapture.log"
    local operational_log="$WORK_DIR/text-${destination}.operational.log"
    local event_file="$WORK_DIR/text.${destination}.events.log"
    local stdout_file="$event_file.console" stderr_file="$capture_log"
    if [[ "$destination" == stderr ]]; then
        stdout_file="$capture_log"; stderr_file="$event_file.console"
    fi
    start_capture_split "$stdout_file" "$stderr_file" tls --libssl "$OPENSSL_LIB" \
        --model text --text-source pcapng --ifname lo \
        --output "$destination" --output "$operational_log.logs.jsonl" "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_openssl_request tls13 "$WORK_DIR/text-stdout.client.log"; then
        stop_capture
        return 1
    fi
    sleep 1
    stop_capture
    assert_no_capture_errors "$capture_log" || return 1
    assert_file_contains "$event_file" "$E2E_TOKEN" "stdout text output" || return 1
    assert_output_isolation "$operational_log" "$event_file" "$E2E_TOKEN" || return 1
    "$WORK_DIR/helpers/ecaptureq_assert" --json-input "$operational_log.logs.jsonl" \
        --format text --sensitive=true --extract-events "$event_file.expected" \
        >"$event_file.validation.log" 2>&1 || return 1
    cmp -s "$event_file" "$event_file.expected" || {
        log_error "Terminal HTTP payload differs from the decoded TEXT event"
        return 1
    }
    if [[ "$(grep -c '^\[log_type=event capture_format=text module=tls\] ' "$event_file.console")" != 2 ]]; then
        log_error "Expected one terminal prefix per HTTP request and response"
        return 1
    fi
    print_plaintext_preview "$event_file" "$E2E_TOKEN" "linux/tls/text-stdout"
}

case_operational_stream() {
    case_text_stream "$1" || return 1
    assert_file_contains "$WORK_DIR/text-${1}.events.log.runtime.log" "Probe initialized" \
        "typed operational logs on shared stream"
}

case_operational_stdout() {
    case_text_stdout || return 1
    assert_file_contains "$WORK_DIR/text.stdout.events.log.console" "[log_type=log " \
        "terminal operational record discriminator" || return 1
    assert_file_contains "$WORK_DIR/text.stdout.events.log.console" "[log_type=event " \
        "terminal captured-event discriminator"
}

case_keylog_stream() {
    local transport="$1"
    local capture_log="$WORK_DIR/keylog-${transport}.ecapture.log"
    local operational_log="$WORK_DIR/keylog-${transport}.operational.log"
    local keylog_file="$WORK_DIR/openssl.${transport}.keys.log"
    local packet_file="$WORK_DIR/openssl.${transport}.pcapng"
    local packet_log="$WORK_DIR/openssl.${transport}.tshark-capture.log"
    start_output_receiver "$transport" "$keylog_file" keylog || return 1
    start_packet_capture lo "tcp port $TLS_SERVER_PORT" "$packet_file" "$packet_log" || {
        stop_output_receiver || true
        return 1
    }
    if ! start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model keylog \
        --output "$operational_log.logs.jsonl" --"$OUTPUT_RECEIVER_FLAG" "$OUTPUT_RECEIVER_URI" --keylogfile "$keylog_file.local"; then
        stop_packet_capture
        stop_output_receiver || true
        return 1
    fi
    if ! run_openssl_request tls13 "$WORK_DIR/keylog-${transport}.client.log"; then
        stop_capture
        stop_packet_capture
        stop_output_receiver || true
        return 1
    fi
    sleep 1
    stop_capture
    stop_packet_capture
    stop_output_receiver || return 1
    assert_no_capture_errors "$capture_log" || return 1
    if [[ "$transport" == tcp ]]; then
        cmp "$keylog_file.local" "$keylog_file" || {
            log_error "TCP v2 bytes differ from the local native artifact"
            return 1
        }
    fi
    assert_keylog "$keylog_file.local" || return 1
    assert_keylog "$keylog_file" || return 1
    assert_file_not_contains "$operational_log" "TRAFFIC_SECRET" "TLS secret in operational log" || return 1
    assert_tls_plaintext_preview "$packet_file" "$keylog_file" "$E2E_TOKEN" \
        "linux/tls/keylog-${transport}"
}

case_keylog_stdout() {
    local capture_log="$WORK_DIR/keylog-stdout.ecapture.log"
    local operational_log="$WORK_DIR/keylog-stdout.operational.log"
    local keylog_file="$WORK_DIR/openssl.stdout.keys.log"
    local packet_file="$WORK_DIR/openssl.stdout-keylog.pcapng"
    local packet_log="$WORK_DIR/openssl.stdout-keylog.tshark-capture.log"
    start_packet_capture lo "tcp port $TLS_SERVER_PORT" "$packet_file" "$packet_log" || return 1
    if ! start_capture_split "$keylog_file.stdout" "$capture_log" tls --libssl "$OPENSSL_LIB" \
        --model keylog --output stdout --keylogfile "$keylog_file" --output "$operational_log.logs.jsonl"; then
        stop_packet_capture
        return 1
    fi
    if ! run_openssl_request tls13 "$WORK_DIR/keylog-stdout.client.log"; then
        stop_capture
        stop_packet_capture
        return 1
    fi
    sleep 1
    stop_capture
    stop_packet_capture
    assert_file_contains "$keylog_file.stdout" "[log_type=log " "terminal runtime discriminator" || return 1
    assert_file_contains "$keylog_file.stdout" "[log_type=event capture_format=keylog " "terminal event discriminator" || return 1
    assert_no_capture_errors "$capture_log" || return 1
    assert_output_isolation "$operational_log" "$keylog_file" "$E2E_TOKEN" || return 1
    assert_file_not_contains "$operational_log" "TRAFFIC_SECRET" \
        "TLS secret in operational log" || return 1
    assert_keylog "$keylog_file" || return 1
    assert_tls_plaintext_preview "$packet_file" "$keylog_file" "$E2E_TOKEN" \
        "linux/tls/keylog-stdout"
}

case_pcapng_stream() {
    local transport="$1"
    local capture_log="$WORK_DIR/pcapng-${transport}.ecapture.log"
    local operational_log="$WORK_DIR/pcapng-${transport}.operational.log"
    local pcap_file="$WORK_DIR/openssl.${transport}.pcapng"
    start_output_receiver "$transport" "$pcap_file" pcapng || return 1
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model pcapng \
        --output "$operational_log.logs.jsonl" --"$OUTPUT_RECEIVER_FLAG" "$OUTPUT_RECEIVER_URI" --pcapfile "$pcap_file.local" \
        --ifname lo --keylogfile= "tcp port $TLS_SERVER_PORT" || {
        stop_output_receiver || true
        return 1
    }
    if ! run_openssl_request tls13 "$WORK_DIR/pcapng-${transport}.client.log"; then
        stop_capture
        stop_output_receiver || true
        return 1
    fi
    sleep 2
    stop_capture
    stop_output_receiver || return 1
    assert_no_capture_errors "$capture_log" || return 1
    if [[ "$transport" == tcp ]]; then
        cmp "$pcap_file.local" "$pcap_file" || {
            log_error "TCP v2 bytes differ from the local native artifact"
            return 1
        }
    fi
    assert_output_isolation "$operational_log" "$pcap_file" "$E2E_TOKEN" || return 1
    assert_pcapng "$pcap_file.local" || return 1
    assert_pcapng "$pcap_file" || return 1
    assert_pcapng_plaintext_preview "$pcap_file" "$E2E_TOKEN" \
        "linux/tls/pcapng-${transport}"
}

case_pcapng_stdout() {
    local capture_log="$WORK_DIR/pcapng-stdout.ecapture.log"
    local operational_log="$WORK_DIR/pcapng-stdout.operational.log"
    local pcap_file="$WORK_DIR/openssl.stdout.pcapng"
    start_capture_split "$pcap_file.stdout" "$capture_log" tls --libssl "$OPENSSL_LIB" \
        --model pcapng --output stdout --pcapfile "$pcap_file" --output "$operational_log.logs.jsonl" \
        --ifname lo --keylogfile= "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_openssl_request tls13 "$WORK_DIR/pcapng-stdout.client.log"; then
        stop_capture
        return 1
    fi
    sleep 2
    stop_capture
    assert_pcapng_terminal_logs "$pcap_file.stdout" tls || return 1
    assert_no_capture_errors "$capture_log" || return 1
    assert_output_isolation "$operational_log" "$pcap_file" "$E2E_TOKEN" || return 1
    assert_pcapng "$pcap_file" || return 1
    assert_pcapng_plaintext_preview "$pcap_file" "$E2E_TOKEN" "linux/tls/pcapng-stdout"
}

case_ecaptureq_text() {
    local capture_log="$WORK_DIR/ecaptureq-text.ecapture.log"
    local operational_log="$WORK_DIR/ecaptureq-text.operational.log"
    local event_file="$WORK_DIR/ecaptureq-text.events.log"
    local client_log="$WORK_DIR/ecaptureq-text.client.log"
    local port=$((30000 + RANDOM % 20000))
    local endpoint="ws://127.0.0.1:${port}/"
    "$WORK_DIR/helpers/ecaptureq_assert" --server "$endpoint" --ready-file "$client_log.ready" --format text \
        --token "$E2E_TOKEN" >"$client_log" 2>&1 &
    local client_pid=$!
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model text --text-source hook \
        --output "$operational_log.logs.jsonl" --output "$event_file.events.jsonl" --stream-listen "$endpoint" || {
        kill -TERM "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
        return 1
    }
    wait_for_receiver_ready "$client_log.ready" "$client_pid" || return 1
    run_openssl_request tls13 "$WORK_DIR/ecaptureq-text.request.log" || {
        stop_capture
        kill -TERM "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
        return 1
    }
    local client_status=0
    wait "$client_pid" || client_status=$?
    stop_capture
    if ((client_status != 0)); then
        log_error "Strict eCaptureQ client failed"
        cat "$client_log" >&2 || true
        return 1
    fi
    assert_no_capture_errors "$capture_log" || return 1
    assert_file_contains "$client_log" \
        "PROCESS_LOG=1 EVENT=1 FORMAT=CAPTURE_FORMAT_TEXT METADATA=1" \
        "typed eCaptureQ dual-channel result" || return 1
    assert_file_contains "$event_file" "$E2E_TOKEN" "additive raw text event" || return 1
    assert_output_isolation "$operational_log" "$event_file" "$E2E_TOKEN"
}

case_ecaptureq_keylog() {
    local capture_log="$WORK_DIR/ecaptureq-keylog.ecapture.log"
    local operational_log="$WORK_DIR/ecaptureq-keylog.operational.log"
    local keylog_file="$WORK_DIR/ecaptureq-keylog.keys.log"
    local client_log="$WORK_DIR/ecaptureq-keylog.client.log"
    local port=$((30000 + RANDOM % 20000))
    local endpoint="ws://127.0.0.1:${port}/"
    "$WORK_DIR/helpers/ecaptureq_assert" --server "$endpoint" --ready-file "$client_log.ready" --format keylog \
        --capture-file "$keylog_file.stream" --drain \
        >"$client_log" 2>&1 &
    local client_pid=$!
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model keylog \
        --output "$operational_log.logs.jsonl" --keylogfile "$keylog_file" --stream-listen "$endpoint" || {
        kill -TERM "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
        return 1
    }
    wait_for_receiver_ready "$client_log.ready" "$client_pid" || return 1
    if ! run_openssl_request tls13 "$WORK_DIR/ecaptureq-keylog.request.log"; then
        stop_capture
        kill -TERM "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
        return 1
    fi
    local client_status=0
    sleep 1
    stop_capture
    wait "$client_pid" || client_status=$?
    if ((client_status != 0)); then
        log_error "Strict eCaptureQ keylog receiver failed"
        cat "$client_log" >&2 || true
        return 1
    fi
    assert_no_capture_errors "$capture_log" || return 1
    assert_file_contains "$client_log" \
        "PROCESS_LOG=1 EVENT=1 FORMAT=CAPTURE_FORMAT_KEYLOG NATIVE=1" \
        "typed eCaptureQ keylog receiver result" || return 1
    assert_keylog "$keylog_file.stream" || return 1
    assert_keylog "$keylog_file" || return 1
    assert_output_isolation "$operational_log" "$keylog_file" "$E2E_TOKEN" || return 1
    assert_file_not_contains "$operational_log" "TRAFFIC_SECRET" \
        "TLS secret in operational log"
}

case_ecaptureq_pcapng() {
    local capture_log="$WORK_DIR/ecaptureq-pcapng.ecapture.log"
    local operational_log="$WORK_DIR/ecaptureq-pcapng.operational.log"
    local pcap_file="$WORK_DIR/ecaptureq-pcapng.pcapng"
    local client_log="$WORK_DIR/ecaptureq-pcapng.client.log"
    local port=$((30000 + RANDOM % 20000))
    local endpoint="ws://127.0.0.1:${port}/"
    "$WORK_DIR/helpers/ecaptureq_assert" --server "$endpoint" --ready-file "$client_log.ready" --format pcapng \
        --capture-file "$pcap_file.stream" --drain \
        >"$client_log" 2>&1 &
    local client_pid=$!
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model pcapng \
        --output "$operational_log.logs.jsonl" --pcapfile "$pcap_file" --stream-listen "$endpoint" \
        --ifname lo --keylogfile= "tcp port $TLS_SERVER_PORT" || {
        kill -TERM "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
        return 1
    }
    wait_for_receiver_ready "$client_log.ready" "$client_pid" || return 1
    if ! run_openssl_request tls13 "$WORK_DIR/ecaptureq-pcapng.request.log"; then
        stop_capture
        kill -TERM "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
        return 1
    fi
    local client_status=0
    sleep 2
    stop_capture
    wait "$client_pid" || client_status=$?
    if ((client_status != 0)); then
        log_error "Strict eCaptureQ pcapng receiver failed"
        cat "$client_log" >&2 || true
        return 1
    fi
    assert_no_capture_errors "$capture_log" || return 1
    assert_file_contains "$client_log" \
        "PROCESS_LOG=1 EVENT=1 FORMAT=CAPTURE_FORMAT_PCAPNG NATIVE=1" \
        "typed eCaptureQ pcapng receiver result" || return 1
    assert_output_isolation "$operational_log" "$pcap_file" "$E2E_TOKEN" || return 1
    assert_pcapng "$pcap_file.stream" || return 1
    assert_pcapng_plaintext_preview "$pcap_file.stream" "$E2E_TOKEN" "tls/stream-pcapng" || return 1
    assert_pcapng "$pcap_file" || return 1
    assert_pcapng_plaintext_preview \
        "$pcap_file" "$E2E_TOKEN" "linux/tls/ecaptureq-pcapng"
}

case_text_reload_output() {
    local capture_log="$WORK_DIR/reload.ecapture.log"
    local operational_log="$WORK_DIR/reload.operational.log"
    local original_events="$WORK_DIR/reload-original.events.log"
    local port=$((30000 + RANDOM % 20000))
    local endpoint="http://127.0.0.1:$port/tls"
    local request_body="$WORK_DIR/reload-request.json" response_body="$WORK_DIR/reload-response.json"
    local stage marker legacy
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model text --text-source hook \
        --config-listen "127.0.0.1:$port" \
        --output "$operational_log.logs.jsonl" --output "$original_events.events.jsonl" || return 1
    for stage in before reloaded rejected; do
        if [[ "$stage" == reloaded ]]; then
            printf '{"opensslpath":"%s","capturemode":"text","text_source":"hook"}\n' "$OPENSSL_LIB" >"$request_body"
            post_config_update "$endpoint" "$request_body" "$response_body" 1 || return 1
        elif [[ "$stage" == rejected ]]; then
            # Explicit empty/zero legacy fields must also be rejected; endpoints
            # belong to the process and never change during a probe reload.
            for legacy in '"event_collector_addr":""' '"event_collector_addr":"udp://127.0.0.1:9"' \
                '"event_rotate_size_mb":0' '"event_rotate_seconds":0' \
                '"logger_addr":""' '"output":[]' '"stream_listen":""'; do
                printf '{"opensslpath":"%s","capturemode":"text","text_source":"hook",%s}\n' "$OPENSSL_LIB" "$legacy" >"$request_body"
                post_config_update "$endpoint" "$request_body" "$response_body" 0 || return 1
            done
        fi
        marker="${E2E_TOKEN}_RELOAD_${stage}"
        timeout 15 "$OPENSSL_CLIENT" 127.0.0.1 "$TLS_SERVER_PORT" \
            "/e2e?marker=$marker" "$E2E_TOKEN" tls13 \
            >"$WORK_DIR/reload-${stage}.client.log" 2>&1 || { stop_capture; return 1; }
        wait_for_file_contains "$original_events" "$marker" "capture with immutable output after $stage" || {
            stop_capture
            return 1
        }
    done
    stop_capture
    assert_output_isolation "$operational_log" "$original_events" "$E2E_TOKEN" || return 1
    assert_no_capture_errors "$capture_log"
}

# Exercise the shared FIFO sink through the real SDK, NSS encoder and pcapng encoder.
case_fifo() {
    local mode="$1" prefix="$WORK_DIR/fifo-$1"
    local fifo="$prefix.pipe" received="$prefix.received" ready="$prefix.ready"
    local capture_log="$prefix.ecapture.log" packet_file="$prefix.pcapng"
    local status=0 version
    local -a options=(--model "$mode" --output stdout)
    [[ "$mode" == text ]] && received="$prefix.received.events.jsonl"
    mkfifo -m 600 "$fifo" || return 1
    # Open the read end before starting eCapture. Poll avoids treating the
    # initial no-writer state as EOF; after data arrives, EOF must drain cleanly.
    python3 - "$fifo" "$received" "$ready" <<'PYFIFO' &
import os, select, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK)
poller = select.poll()
poller.register(fd, select.POLLIN | select.POLLHUP)
with open(sys.argv[2], "wb", buffering=0) as output:
    with open(sys.argv[3], "w") as ready:
        ready.write("ready\n")
    while True:
        if not poller.poll(30000):
            raise SystemExit("FIFO reader timed out")
        data = os.read(fd, 65536)
        if not data:
            break
        output.write(data)
os.close(fd)
PYFIFO
    OUTPUT_RECEIVER_PID=$!
    OUTPUT_RECEIVER_MODE=""
    wait_for_receiver_ready "$ready" "$OUTPUT_RECEIVER_PID" || {
        stop_output_receiver || true; return 1;
    }
    case "$mode" in
        text) options+=(--text-source pcapng --ifname lo --output "$fifo" "tcp port $TLS_SERVER_PORT") ;;
        keylog)
            options+=(--keylogfile "$fifo")
            start_packet_capture lo "tcp port $TLS_SERVER_PORT" "$packet_file" "$prefix.packet.log" || {
                stop_output_receiver || true; return 1;
            }
            ;;
        pcapng) options+=(--ifname lo --pcapfile "$fifo" "tcp port $TLS_SERVER_PORT") ;;
    esac
    if start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" "${options[@]}"; then
        for version in tls12 tls13; do
            run_openssl_request "$version" "$prefix.$version.client.log" || status=1
        done
        if [[ "$mode" == text ]]; then
            wait_for_file_contains "$prefix.received" "$E2E_TOKEN" "live SDK text through FIFO" || status=1
        fi
        sleep 1
        stop_capture || status=1
    else
        status=1
    fi
    stop_packet_capture || status=1
    stop_output_receiver || status=1
    ((status == 0)) || return 1
    [[ -p "$fifo" ]] || { log_error "FIFO was replaced"; return 1; }
    assert_no_capture_errors "$capture_log" || return 1
    case "$mode" in
        text)
            "$WORK_DIR/helpers/ecaptureq_assert" --json-input "$received" --format text --sensitive=true \
                --extract-events "$prefix.events" >"$prefix.validation.log" 2>&1 || return 1
            assert_file_contains "$prefix.events" "$E2E_TOKEN" "SDK text through FIFO"
            ;;
        keylog)
            assert_keylog "$received" || return 1
            assert_file_contains "$received" CLIENT_RANDOM "TLS 1.2 FIFO keylog" || return 1
            assert_file_contains "$received" CLIENT_TRAFFIC_SECRET_0 "TLS 1.3 FIFO keylog" || return 1
            assert_tls_plaintext_preview "$packet_file" "$received" "$E2E_TOKEN" "linux/tls/keylog-fifo" 0 || return 1
            assert_tls_plaintext_preview "$packet_file" "$received" "$E2E_TOKEN" "linux/tls/keylog-fifo" 1
            ;;
        pcapng)
            assert_pcapng "$received" || return 1
            assert_pcapng_plaintext_preview "$received" "$E2E_TOKEN" "linux/tls/pcapng-fifo" 0 || return 1
            assert_pcapng_plaintext_preview "$received" "$E2E_TOKEN" "linux/tls/pcapng-fifo" 1
            ;;
    esac
}

case_pcapng_burst() {
    local capture_log="$WORK_DIR/pcapng-burst.ecapture.log"
    local client_log="$WORK_DIR/pcapng-burst.client.log"
    local pcap_file="$WORK_DIR/openssl-burst.pcapng"
    local min_packets=1024 attempt
    start_capture "$capture_log" tls --libssl "$OPENSSL_LIB" --model pcapng \
        --ifname lo --pcapfile "$pcap_file" --keylogfile= "tcp port $TLS_SERVER_PORT" || return 1
    if ! run_openssl_burst "$client_log"; then
        stop_capture
        return 1
    fi
    sleep 2
    # Clients can exit while the perf reader still has burst packets to deliver.
    # The final checks below inspect the closed file, including its last batch.
    for ((attempt = 0; attempt < 30; attempt++)); do
        kill -0 "$CAPTURE_PID" 2>/dev/null || break
        "$PCAPNG_CHECK" --require-dsb --min-packets "$min_packets" "$pcap_file" >/dev/null 2>&1 && break
        sleep 0.5
    done
    stop_capture || return 1

    assert_file_contains "$capture_log" "Probe closed" \
        "graceful capture shutdown" || return 1
    assert_no_capture_errors "$capture_log" || return 1
    assert_file_not_contains "$capture_log" "Packet captured:" \
        "per-packet INFO output in pcapng mode" || return 1
    assert_pcapng "$pcap_file" "$min_packets" || return 1
    assert_pcapng_plaintext_preview \
        "$pcap_file" "$E2E_TOKEN" "linux/tls/pcapng-burst"
}

main() {
    setup_linux_suite tls
    build_openssl_client

    local fifo_mode
    for fifo_mode in text keylog pcapng; do
        mode_enabled "$fifo_mode" && run_case "linux/tls/$fifo_mode-fifo" case_fifo "$fifo_mode"
    done
    run_case "linux/tls/invalid-output-combinations" case_invalid_output_combinations
    mode_enabled text && run_case "linux/tls/text" case_text
    mode_enabled text && run_case "linux/tls/text-reload-output" case_text_reload_output
    mode_enabled text && run_case "linux/tls/text-stdout" case_text_stdout
    mode_enabled text && run_case "linux/tls/text-stderr" case_text_stdout stderr
    mode_enabled text && run_case "linux/tls/text-tcp" case_text_stream tcp
    mode_enabled text && run_case "linux/tls/text-websocket" case_text_stream ws
    mode_enabled text && run_case "linux/tls/output-log-stdout" case_operational_stdout
    mode_enabled text && run_case "linux/tls/output-log-tcp" case_operational_stream tcp
    mode_enabled text && run_case "linux/tls/output-log-websocket" case_operational_stream ws
    mode_enabled text && run_case "linux/tls/ecaptureq-receiver-text" case_ecaptureq_text
    mode_enabled keylog && run_case "linux/tls/keylog-tls12-tls13" case_keylog
    mode_enabled keylog && run_quic_keylog_cases
    mode_enabled keylog && run_case "linux/tls/keylog-stdout" case_keylog_stdout
    mode_enabled keylog && run_case "linux/tls/keylog-tcp" case_keylog_stream tcp
    mode_enabled keylog && run_case "linux/tls/keylog-websocket" case_keylog_stream ws
    mode_enabled keylog && run_case "linux/tls/ecaptureq-receiver-keylog" case_ecaptureq_keylog
    mode_enabled pcapng && run_case "linux/tls/pcapng-with-dsb" case_pcapng
    mode_enabled pcapng && run_case "linux/tls/pcapng-tcp" case_pcapng_stream tcp
    mode_enabled pcapng && run_case "linux/tls/pcapng-websocket" case_pcapng_stream ws
    mode_enabled pcapng && run_case "linux/tls/pcapng-stdout" case_pcapng_stdout
    mode_enabled pcapng && run_case "linux/tls/ecaptureq-receiver-pcapng" case_ecaptureq_pcapng
    mode_enabled text && run_case "linux/tls/text-pcapng-http-default-source" case_text_pcapng
    mode_enabled text && run_case "linux/tls/multi-libssl-text-pcapng" case_multi_libssl_text_pcapng
    mode_enabled pcapng && run_case "linux/tls/multi-libssl-pcapng" case_multi_libssl_pcapng
    mode_enabled text && run_case "linux/tls/multi-libssl-start-failure" case_multi_libssl_start_failure
    if mode_enabled text; then
        local suite
        for suite in aes128 aes256 chacha; do
            run_case "linux/tls/text-key-update-$suite" case_text_key_update "$suite"
        done
        for suite in aes128 aes256; do
            run_case "linux/tls/text-dtls-$suite" case_text_dtls "$suite"
        done
    fi
    if mode_enabled pcapng && [[ "${E2E_STRESS:-0}" == "1" ]]; then
        run_case "linux/tls/pcapng-burst-no-drop" case_pcapng_burst
    fi

    print_summary "Linux OpenSSL TLS E2E"
}

main "$@"
