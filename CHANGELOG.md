# v2.12.2 (2026-12-19)

## TLS capture and decryption

* `tls`, `gotls`, and `gnutls` now handle raw IP packets on VPN and cellular interfaces in live text mode and saved pcapng files. Select the interface explicitly with `-i tun0` or `-i rmnet_data3`. Automatic selection still considers only Ethernet interfaces. [#1162](https://github.com/gojue/ecapture/pull/1162)
* OpenSSL and GoTLS now accept active interfaces without an IP address, including bridge ports. IPv4 traffic on dual-stack sockets now retains the process ID and name when both endpoints use IPv4-mapped IPv6 addresses. [#1131](https://github.com/gojue/ecapture/pull/1131) · [#1163](https://github.com/gojue/ecapture/pull/1163)
* On Android, `tls` in the default `--model text --text-source pcapng` mode now captures handshakes from native apps that load a separate, byte-identical system copy of Conscrypt’s BoringSSL. An explicit `--libssl` still selects only the requested file. [#1158](https://github.com/gojue/ecapture/pull/1158)
* Upgraded `ecapture_decryptor` to v1.4.7. HTTP/3 requests and responses now stay on the correct connection across QUIC Retry when the client uses a zero-length connection ID. On OpenSSL 3.5.5 with QUIC v1, the key log can still miss the first client application traffic secret when the connection carries only one request and response. [#1152](https://github.com/gojue/ecapture/pull/1152) · [#1162](https://github.com/gojue/ecapture/pull/1162)
* OpenSSL 3.2+ probes check the object type before reading TLS fields, avoiding invalid reads from QUIC objects. GoTLS now reads arguments correctly from Go 1.17 binaries on amd64 and closes the target ELF file after parsing, preventing descriptor leaks on reload. [#1151](https://github.com/gojue/ecapture/pull/1151) · [#1121](https://github.com/gojue/ecapture/pull/1121)

## Key logs and diagnostics

* TLS 1.3 key logs now support CCM and AEGIS suites, preserve trailing zero bytes in secrets, and skip events with unknown secret lengths. OpenSSL no longer emits a spurious `CLIENT_EARLY_TRAFFIC_SECRET` entry. [#1117](https://github.com/gojue/ecapture/pull/1117) · [#1116](https://github.com/gojue/ecapture/pull/1116)
* Key log deduplication now remembers at most 65,536 entries to bound memory use during long captures. A repeated secret can appear again after its entry expires. [#1136](https://github.com/gojue/ecapture/pull/1136)
* Perf readers no longer format captured payloads for debug logs. Malformed length fields in GoTLS secret and MySQL query events no longer cause a panic. [#1125](https://github.com/gojue/ecapture/pull/1125) · [#1122](https://github.com/gojue/ecapture/pull/1122)

## Output and shutdown

* You can now stop or reload an idle pcapng or decoded text capture before the first packet arrives. eCapture logs a warning and continues shutdown or reload. In decoded text mode, incomplete connections alone also produce a warning once the remaining events have drained. Input failures, output failures, and drain timeouts still cause a nonzero exit. [#1128](https://github.com/gojue/ecapture/pull/1128) · [#1166](https://github.com/gojue/ecapture/pull/1166)
* With `--perf-reorder`, the last events on an idle reader now arrive after the configured delay. WebSocket pcapng streams also reorder packets across adjacent batches so a TCP FIN can follow earlier data that arrived late. [#1124](https://github.com/gojue/ecapture/pull/1124) · [#1150](https://github.com/gojue/ecapture/pull/1150)
* Hook-based text events now report wall-clock timestamps in JSON Lines and Protobuf v2, fixing dates in January 1970. Console logs preserve large integers and print startup fields only once. [#1142](https://github.com/gojue/ecapture/pull/1142) · [#1155](https://github.com/gojue/ecapture/pull/1155)
* NSPR text output now includes the captured payload. The Bash probe also searches `/lib64` and `/usr/lib64` for the linked readline library. [#1139](https://github.com/gojue/ecapture/pull/1139) · [#1133](https://github.com/gojue/ecapture/pull/1133)

[Full changelog for v2.12.1 to v2.12.2](https://github.com/gojue/ecapture/compare/v2.12.1...v2.12.2)

<hr>

# v2.12.1 (2026-12-06)

## TLS capture fixes

* Fixed an OpenSSL capture crash when the same process reported an existing socket under a different file descriptor. [#1112](https://github.com/gojue/ecapture/pull/1112)
* GoTLS now resolves probe offsets correctly in externally linked Go binaries where native startup code precedes `runtime.text`. [#1105](https://github.com/gojue/ecapture/pull/1105)
* On Linux, eCapture can find BoringSSL’s `ssl_log_secret` in the library’s ELF symbol table. On Android 14–16, the handshake fallback now labels TLS 1.3 client and server application traffic secrets according to the endpoint’s role. [#1107](https://github.com/gojue/ecapture/pull/1107) · [#1106](https://github.com/gojue/ecapture/pull/1106)
* Android TLS CO-RE probes now use the running kernel’s `vmlinux` BTF for relocation. This avoids load failures caused by unrelated vendor module BTF. [#1109](https://github.com/gojue/ecapture/pull/1109)
* Fixed a cleanup panic that could hide the original error when eBPF manager initialization failed. [#1103](https://github.com/gojue/ecapture/pull/1103)
* OpenSSL hex dumps now show the event’s wall-clock timestamp, matching the plain-text output. [#1108](https://github.com/gojue/ecapture/pull/1108)

## Output changes

* `--output`, `--keylogfile`, and `--pcapfile` now accept named pipes (FIFOs) for JSON Lines, NSS key logs, and pcapng respectively. Create the FIFO and open its reader before starting eCapture. [#1102](https://github.com/gojue/ecapture/pull/1102)
* Regular JSON output files append each line immediately and run `fsync` in the background after 100 pending records or 500 ms from the first pending record, whichever comes first. Closing the file syncs the remainder. Across three VM bursts under ext4 disk contention, missing output markers fell from 421 of 3,000 to zero. [#1114](https://github.com/gojue/ecapture/pull/1114)
* Terminal text output prints one prefix per event and preserves line breaks in HTTP headers and bodies. Decoded text shows the PID and process name separately from the connection. In native `--model pcapng` mode, the terminal now shows only runtime logs. [#1099](https://github.com/gojue/ecapture/pull/1099) · [#1098](https://github.com/gojue/ecapture/pull/1098)

[Full changelog for v2.12.0 to v2.12.1](https://github.com/gojue/ecapture/compare/v2.12.0...v2.12.1)

<hr>

# v2.12.0 (2026-11-21)

## Breaking Changes / Migration

**Upgrade capture commands and receivers together.** eCapture now routes runtime logs and captured events through a repeatable `--output` flag. Files and outgoing TCP connections carry Protobuf v2 JSON Lines. WebSocket subscribers receive binary v2 records. The legacy flags below have been removed without aliases. [#1094](https://github.com/gojue/ecapture/pull/1094)

| v2.11.0 configuration | v2.12.0 migration |
| --- | --- |
| `--eventaddr`, `--logaddr` / `-l` | Repeat `--output` once per destination. With no flag, logs and events go to `stdout`. Explicit destinations replace that default. Use `stdout` or `stderr` for labeled text, and a path, `file:///PATH`, or `tcp://HOST:PORT` for JSON Lines. |
| `--ecaptureq ws://HOST:PORT/PATH` | Use `--stream-listen ws://HOST:PORT/PATH`. Clients connect to eCapture and must negotiate the `ecapture.v2` subprotocol. Existing v1 clients need a v2 decoder. |
| Outgoing `ws://` or `wss://` event/log destinations | Migrate the receiver to JSON Lines over TCP, or have it subscribe to `--stream-listen`. |
| `--listen HOST:PORT` | Use `--config-listen HOST:PORT` for HTTP configuration updates. Both the HTTP and WebSocket listeners are disabled by default. |
| `--eventroratesize`, `--eventroratetime` | Remove these flags from startup scripts. File rotation has no CLI replacement. |
| `-m keylog` or `-m pcapng` with an implicit filename or redirected stdout | Specify a local `--keylogfile PATH` or `--pcapfile PATH` for the corresponding mode. Keep it separate from any `--output` file. |

For `tls` (OpenSSL/BoringSSL), `gotls`, and `gnutls`, the default `--model text --text-source pcapng` writes decoded messages and runtime logs to the selected outputs. In this mode, `--pcapfile` and `--keylogfile` can optionally save the packets and secrets used for decryption. In keylog and pcapng modes, an `--output` file receives only runtime logs.

```shell
# Keep decoded text on the terminal and also save structured records.
sudo ecapture tls --model text --text-source pcapng --output stdout --output capture.jsonl

# Save packets and TLS secrets for Wireshark, with runtime logs in a separate file.
sudo ecapture tls --model pcapng --pcapfile capture.pcapng --output runtime.jsonl
```

## Receivers and runtime updates

* V2 `TEXT` events carry formatted output and available process, network, and TLS metadata. To reconstruct a key log or pcapng file over TCP or WebSocket, decode each `EVENT` and append its `keylog.data` or `pcapng.data` bytes in order. The former Go server package `pkg/ecaptureq` moved under `internal/`. Go receivers can use the public `protobuf/gen/v2` message types. [Protocol reference](protobuf/PROTOCOLS.md) · [Receiver example](examples/ecaptureq_client/README.md) · [#1096](https://github.com/gojue/ecapture/pull/1096)
* Reload appends to the collector's local capture files and ends the current network connections. TCP output reconnects, while WebSocket clients must resubscribe. Use a fresh receiver file for each connection. A late pcapng subscriber receives new section headers and future packets and secrets only. Keep interrupted files partial, since TCP EOF alone cannot confirm completion. [Output migration guide](docs/event-forward-api.md)
* The core HTTP reload API rejects legacy routing fields and process-lifetime output settings, including explicit `null`. Restart eCapture to change destinations or listener addresses. [HTTP configuration guide](docs/remote-config-update-api.md)
* A new subscriber receives a `collector_info` snapshot before recent logs and live events. It identifies the collector host, build, active module, capture mode, text source, and configured destinations. [#1095](https://github.com/gojue/ecapture/pull/1095)

## CLI help and fixes

* Command help now shows aliases and examples and explains units, defaults, and mode-specific file requirements. Both `ecapture tls --help` and `ecapture help tls` work as a regular user. [#1097](https://github.com/gojue/ecapture/pull/1097)
* Fixed a case where a disabled debug diagnostic could suppress the next TLS decryption warning at the default log level. [#1096](https://github.com/gojue/ecapture/pull/1096)

[Changes since v2.11.0](https://github.com/gojue/ecapture/compare/v2.11.0...449ae3c83b49d2d85a4f880fe273f9e50055f963)

<hr>

# v2.11.0 (2026-11-14)

## Breaking Changes / Migration

**The default text-mode data source for `tls` (OpenSSL/BoringSSL), `gotls`, and `gnutls` changes from `hook` to `pcapng`.** Commands that omit `--text-source` now feed captured packets and TLS secrets into the live decryption SDK and output reconstructed messages, rather than individual TLS function-hook reads and writes. The same default applies to HTTP configuration when `text_source` is omitted or empty. [#1091](https://github.com/gojue/ecapture/pull/1091)

* Text output remains plaintext, with complete HTTP/1.1 and HTTP/2 messages by default. Output goes to `--eventaddr` (stdout by default); raw pcapng and standalone keylog files are saved only when `--pcapfile` or `--keylogfile` is explicitly set.
* Packet capture now applies to the default text path. When `-i` is omitted, all three modules automatically select a usable Ethernet interface, preferring the lowest-metric IPv4/IPv6 default route, then traffic counters or an up interface. Startup logs name the selected interface and explain the `-i` / `--ifname` override. Only that interface is captured; specify `-i lo` for loopback traffic. [#1091](https://github.com/gojue/ecapture/pull/1091)
* Update scripts that parse hook-specific output to consume SDK-decoded messages, or explicitly use `--text-source hook` to retain the previous behavior without packet capture. Hook-based plaintext capture remains available during its gradual deprecation; TLS secret capture hooks are not deprecated. [#1086](https://github.com/gojue/ecapture/pull/1086), [#1091](https://github.com/gojue/ecapture/pull/1091)

Recommended commands with the source explicitly selected:

```shell
sudo ecapture tls --model text --text-source pcapng
sudo ecapture gotls --model text --text-source pcapng --elfpath /path/to/go-client
sudo ecapture gnutls --model text --text-source pcapng --gnutls /path/to/libgnutls.so
```

For legacy hook output, use `sudo ecapture tls --model text --text-source hook`; the same source option applies to `gotls` and `gnutls`. For raw decrypted bytes or additional protocol parsers, see the [text decryption options](README.md#live-decryption-for-text-output).

## Features

* Preserve captured PID, process name, and endpoint ownership through pcapng files and live decryption for the core TLS modules, including typed eCaptureQ output. Unknown attribution remains unknown. [#1087](https://github.com/gojue/ecapture/pull/1087)
* Capture process argument snapshots of up to 256 bytes, with an explicit truncation flag, and store them in pcapng packet comments. Extend the Wireshark Lua plugin to display arguments alongside PID and process name. [#1088](https://github.com/gojue/ecapture/pull/1088)
* Extend the eCaptureQ Protobuf event with optional process arguments, truncation status, and non-secret TLS handshake metadata, including observed version, cipher, ALPN, SNI, and JA3/JA4 fingerprints when available. Existing field numbers and payloads remain compatible. [#1089](https://github.com/gojue/ecapture/pull/1089)

## Fixes

* Stop capture, clean up resources, and exit nonzero when the live decryption pipeline terminates unexpectedly, even if no further packets arrive. Interrupt blocked pipe/network output and stop retrying failed pcapng writes. Log terminal failures once and rate-limit connection diagnostics; connection diagnostics alone do not stop healthy traffic. [#1092](https://github.com/gojue/ecapture/pull/1092)
* Reject premature OpenSSL secret snapshots before the client random is initialized, including reused sessions after `SSL_clear`. Correct container E2E PID assertions to use kernel TGIDs and exercise DTLS connection reset. [#1090](https://github.com/gojue/ecapture/pull/1090)
* Fix x86 non-CO-RE builds with Linux 7.x headers and older Clang by limiting duplicate address-space diagnostic suppression to the kernel header include tree. Keep probe-code diagnostics enabled and extend the header regression checks. [70dc9a6](https://github.com/gojue/ecapture/commit/70dc9a6dead572634c6d08d7e6d60e7b06e87676)

## Dependencies and CI

* Upgrade `ecapture_decryptor` from v1.4.0 to v1.4.4, `golang.org/x/sys` to v0.50.0, `golang.org/x/sync` to v0.25.0, and `golang.org/x/text` to v0.44.0.
* Build amd64, arm64, and loong64 release packages in parallel architecture jobs, then collect validated artifacts in a single publishing job for checksums, releases, and Docker packaging. [#1083](https://github.com/gojue/ecapture/pull/1083)
* Clean dedicated LoongArch E2E captures and keylogs after success, failure, or cancellation; retain the uploaded test log for seven days. [#1085](https://github.com/gojue/ecapture/pull/1085)

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.10.0...v2.11.0

<hr>

# v2.10.0 (2026-11-07)

## Features

* Expand `--text-source pcapng` for TLS, GoTLS, and GnuTLS with official `ecapture_decryptor` v1.4.0 (upgraded from v1.2.0), including HTTP/3 over QUIC v1/v2, TLS SHA-384 support, late QUIC secrets, and bounded connection waits and resource usage. The default text source remains `hook`. [#1080](https://github.com/gojue/ecapture/pull/1080), [#1082](https://github.com/gojue/ecapture/pull/1082)
* Add `--text-raw` for authenticated TLS/QUIC STREAM bytes and QUIC DATAGRAM messages. Preserve complete structured metadata, empty messages, stream boundaries, and binary payloads in text and typed eCaptureQ output. [#1080](https://github.com/gojue/ecapture/pull/1080), [#1082](https://github.com/gojue/ecapture/pull/1082)
* Add explicit `--text-protocol` selection for DoT, DoH over HTTP/1.1/2/3, DoQ over QUIC v1/v2, MQTT 3.1.1, and fixed-length Redis RESP2/RESP3. [#1082](https://github.com/gojue/ecapture/pull/1082)
* Add `--text-http-events` for incremental HTTP/1.x, HTTP/2, HTTP/3, SSE, and HTTP/2 gRPC output, with optional bounded gzip decoding through `--text-max-decoded-body`. Support WebSocket fragmentation, control frames, and negotiated permessage-deflate. [#1082](https://github.com/gojue/ecapture/pull/1082)
* Add `--text-tls-upgrade` selectors for SMTP/IMAP/POP3 STARTTLS, LDAP, PostgreSQL/MySQL SSLRequest, and HTTP/HTTPS CONNECT. These selectors handle TLS negotiation; mail/database application bytes require raw output when no parser is available. HTTPS CONNECT supports one inner TLS layer. [#1082](https://github.com/gojue/ecapture/pull/1082)
* Add `--text-udp-protocol dtls` for DTLS 1.2 ECDHE-RSA AES-128/256-GCM records, and fix OpenSSL DTLS master-secret handling to produce the required `CLIENT_RANDOM` keylogs. [#1082](https://github.com/gojue/ecapture/pull/1082)

These decrypt options require text mode with the pcapng source and are also available through HTTP reload configuration. See the [option reference](README.md#live-decryption-for-text-output) for selection and output details.

## What's Changed

* gnutls: add measured upstream GnuTLS 3.8.10–3.8.13 layouts and require both TLS 1.2 and TLS 1.3 decryption in keylog E2E checks. [#1077](https://github.com/gojue/ecapture/pull/1077)
* decrypt: report payload-free diagnostics for incomplete or unsupported traffic; keep normal secret-wait and key-update progress at debug level. Validate decrypt options before creating output files. [#1080](https://github.com/gojue/ecapture/pull/1080), [#1082](https://github.com/gojue/ecapture/pull/1082)
* test: verify HTTP/3 over QUIC v1/v2 with concurrent connections and multiple streams. Add 26 live-capture cases for the new protocols, TLS 1.3 bidirectional KeyUpdate, and DTLS; check exact bytes and metadata, with SSE/gRPC output required before response completion. The integration passed 100/100 core cases on Linux ARM64 and 79/79 OpenSSL/GoTLS cases on native LoongArch. [#1080](https://github.com/gojue/ecapture/pull/1080), [#1082](https://github.com/gojue/ecapture/pull/1082)
* test: use tshark/editcap 4.4+ for independent QUIC checks and preload only the capture's embedded secrets when validating late DSBs. Disable fixture VCS stamping so root can build in runner-owned checkouts. [#1080](https://github.com/gojue/ecapture/pull/1080)
* build: unify amd64, arm64, and loong64 release/PR build entry points on Ubuntu 24.04; build amd64/arm64 Docker images from the same published Linux binaries. Support native Debian 13+ LoongArch builds and use LLVM/Clang/LLD 22.1.8 for LoongArch static PIE linking. [#1073](https://github.com/gojue/ecapture/pull/1073), [#1075](https://github.com/gojue/ecapture/pull/1075)
* ci: add trusted native LoongArch OpenSSL/GoTLS E2E with a restricted runner entry point, streamed output, and task cleanup. [#1074](https://github.com/gojue/ecapture/pull/1074), [#1076](https://github.com/gojue/ecapture/pull/1076), [#1079](https://github.com/gojue/ecapture/pull/1079)
* docs: consolidate documentation and legacy test coverage, and refresh project logos and embedded illustrations. [#1071](https://github.com/gojue/ecapture/pull/1071), [#1072](https://github.com/gojue/ecapture/pull/1072), [#1078](https://github.com/gojue/ecapture/pull/1078)

## Known Limitations

* Some zero-length-client-CID QUIC captures still fail connection routing in decryptor v1.4.0. The maintained DoQ/DATAGRAM live baseline uses verified eight-byte client CIDs.
* Live ECH decryption remains unavailable because current probes do not collect `ECH_SECRET`/`ECH_CONFIG`. SDK support alone does not establish eCapture capture support.
* DTLS and QUIC DATAGRAM support does not imply WebRTC, WebTransport, or MASQUE decoding. The live integration suite does not cover the SDK's complete advanced QUIC state matrix; see the [E2E scope](test/e2e/README.md).

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.9.1...v2.10.0

<hr>

# v2.9.1 (2026-10-31)

## What's Changed

* build: fix non-CO-RE compilation with Linux 6.19+ / 7.x kernel headers, including tagged anonymous fields and x86 ftrace declarations; add compiler regression checks to amd64 and arm64 CI by @cfc4n in https://github.com/gojue/ecapture/pull/1069
* build: use `-static-pie` for amd64/arm64 cgo and external linking to produce static PIE binaries by @RocketMaDev in https://github.com/gojue/ecapture/pull/1068
* build: strip DWARF debug information from CO-RE and non-CO-RE eBPF objects with `llvm-strip`, retaining BTF and reducing binary size by @RocketMaDev in https://github.com/gojue/ecapture/pull/1067

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.9.0...v2.9.1

<hr>

# v2.9.0 (2026-10-24)

## 🚀 Features
- Add `pcapng` as a new data source for text mode across the `openssl` (aka `tls`), `gotls`, and `gnutls` modules. Set with `--text-source pcapng`, it streams captured packets and DSB blocks through the decrypt SDK and reconstructs complete HTTP/1.1 and HTTP/2 requests and responses with network metadata.
  - `hook` remains the default text source; a raw pcapng copy is saved only when `--pcapfile` is specified.
  - Packet timestamps are converted from TC monotonic time to Unix time before pcapng serialization.

## What's Changed

* cli: hint text mode to use --text-source pcapng by @cfc4n in https://github.com/gojue/ecapture/pull/1066
* tls: stream pcapng DSB into HTTP text output by @cfc4n in https://github.com/gojue/ecapture/pull/1063
* refactor: replace gin.Context with net/http.Request in config factory functions by @cfc4n

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.8.2...v2.9.0

<hr>

# v2.8.2 (2026-10-19)

## What's Changed

* build: include Android executable in release archives by @cfc4n in https://github.com/gojue/ecapture/pull/1065

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.8.1...v2.8.2

<hr>

# v2.8.1 (2026-10-14)

## What's Changed

* openssl: keep connection metadata private by @cfc4n in https://github.com/gojue/ecapture/pull/1061
* build: make TARGET_ARCH the public artifact selector by @cfc4n in https://github.com/gojue/ecapture/pull/1062

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.8.0...v2.8.1

<hr>

# v2.8.0 (2026-10-11)

## What's Changed

* build: support Linux/LoongArch64 (kernel 6.6+) cross-builds, tar/deb release artifacts, and QEMU user-mode smoke tests by @cfc4n in https://github.com/gojue/ecapture/pull/1058
* feat(gnutls): add text, keylog, and pcapng capture modes by @cfc4n in https://github.com/gojue/ecapture/pull/1052
* output: separate operational logs from captured event streams, unify `--eventaddr` destinations, and publish typed eCaptureQ events by @cfc4n in https://github.com/gojue/ecapture/pull/1055
* fix(cli): apply shared probe configuration consistently and preserve event destinations and rotation across reloads by @cfc4n in https://github.com/gojue/ecapture/pull/1056
* fix(probe): select CO-RE or non-CO-RE bytecode from the embedded assets available in each build by @cfc4n in https://github.com/gojue/ecapture/pull/1057
* fix(pcapng): prevent packet loss during bursts and drain queued TLS secrets before packet flush by @cfc4n in https://github.com/gojue/ecapture/pull/1049
* test: add TLS performance and event-loss benchmarks by @cfc4n in https://github.com/gojue/ecapture/pull/1051
* docs: unify agent guidance and refresh the READMEs by @cfc4n in https://github.com/gojue/ecapture/pull/1048
* docs: refine the README header layout by @cfc4n in https://github.com/gojue/ecapture/pull/1050

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.7.0...v2.8.0

<hr>

# v2.7.0 (2026-10-05)

## What's Changed

* build(deps): bump github.com/quic-go/quic-go from 0.59.0 to 0.59.1 by @dependabot[bot] in https://github.com/gojue/ecapture/pull/1032
* mysqld: load correct eBPF asset name for core/non-core builds by @cfc4n with @Copilot in https://github.com/gojue/ecapture/pull/1035
* feat: update openssl 3.0.22/3.4.7/3.5.8/3.6.4/4.0.2 by @cfc4n in https://github.com/gojue/ecapture/pull/1043
* fix: detect Android OpenSSL from embedded version by @cfc4n with @Copilot in https://github.com/gojue/ecapture/pull/1041
* fix: trim zero padding from TLS 1.3 NSS keylogs by @cfc4n with @Copilot in https://github.com/gojue/ecapture/pull/1036
* fix: handle tagged Android pointers in OpenSSL probes by @cfc4n with @Copilot in https://github.com/gojue/ecapture/pull/1039
* test(e2e): rebuild TLS coverage matrix by @cfc4n in https://github.com/gojue/ecapture/pull/1045
* fix(openssl): scope tagged pointer reads by @cfc4n in https://github.com/gojue/ecapture/pull/1046
* fix(e2e): close TLS validation gaps by @cfc4n in https://github.com/gojue/ecapture/pull/1047

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.6.0...v2.7.0

<hr>

# v2.6.0 (2026-09-09)

## What's Changed

* textfix!: correct go.mod module path to include /v2 suffix by @cfc4n in https://github.com/gojue/ecapture/pull/1026
* fix(cli): propagate eventaddr to TLS probes by @zidonghua-source in https://github.com/gojue/ecapture/pull/1027
* Android 17 (API 37) BoringSSL: version offsets + TLS 1.3 keylog client/server + length fixes by @EJ in https://github.com/gojue/ecapture/pull/1029
* test(e2e): install dnsutils in CI and fallback route detection when DNS fails by @cfc4n in https://github.com/gojue/ecapture/pull/1030
* chore(deps): refresh Go dependencies and update CI configurations by @cfc4n in https://github.com/gojue/ecapture/pull/1031

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.5.2...v2.6.0

<hr>

# v2.5.2 (2026-07-12)

## What's Changed

* chore(deps): update Go toolchain from 1.24.x to 1.25.12 by @cfc4n in https://github.com/gojue/ecapture/pull/1024
* fix(gotls): segment BPF perf events into 16KB chunks for single hook output by @skylar2826 in https://github.com/gojue/ecapture/pull/1020
* test(e2e): improve pcap interface detection with route verification by @cfc4n in https://github.com/gojue/ecapture/pull/1021
* fix(nspr): fix bytecode loading and complete eBPF probe implementation by @cfc4n in https://github.com/gojue/ecapture/pull/1017
* builder: simplify Dockerfile and fix CI build issues by @cfc4n

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.5.1...v2.5.2
<hr>

# v2.5.1 (2026-06-20)

## What's Changed

* fix: OpenSSL version-to-bytecode mapping bugs + Docker build reproducibility by @cfc4n in https://github.com/gojue/ecapture/pull/1015

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.5.0...v2.5.1
<hr>

# v2.5.0 (2026-06-19)

## What's Changed

* feat: Support for the latest OpenSSL 4.0.2 and the latest 3.x series. by @cfc4n in https://github.com/gojue/ecapture/pull/1014

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.4.2...v2.5.0
<hr>

# v2.4.2 (2026-05-31)

## What's Changed

* *: fix BoringSSL keylog capture on Android 15/16 by @colorcc1024 in https://github.com/gojue/ecapture/pull/1008
* fix: error code incremented correctly by @WankkoRee in https://github.com/gojue/ecapture/pull/1010

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.4.1...v2.4.2
<hr>

# v2.4.1 (2026-05-22)

## What's Changed

* fix: add default value to MasterHookFuncs as v1 by @WankkoRee in https://github.com/gojue/ecapture/pull/1005
* feat: implement probabilistic upgrade check and fix release URL by @cfc4n in https://github.com/gojue/ecapture/pull/1007
* fix: add newline when write keylog by @WankkoRee in https://github.com/gojue/ecapture/pull/1004

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.4.0...v2.4.1
<hr>

# v2.4.0 (2026-05-10)

## What's Changed

* feat(android16): support BoringSSL TLS capture on Android 16 by @cfc4n in https://github.com/gojue/ecapture/pull/998
* fix: prevent data loss on EventProcessor shutdown due to worker abandonment by @Copilot in https://github.com/gojue/ecapture/pull/1000
* refactor: generalize perf event reorder handling by @zenyanle in https://github.com/gojue/ecapture/pull/991
* chore: remove unused tools/ directory (check_dsb.go) by @cfc4n in https://github.com/gojue/ecapture/pull/997

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.3.0...v2.4.0
<hr>

# v2.3.0 (2026-04-26)

## What's Changed

* feat: gotls upload sequence — fix issue where disorderly packet arrival causes uninterpretable file content by @zenyanle in https://github.com/gojue/ecapture/pull/978
* feat: disable HTTP server by default by @Xeonacid in https://github.com/gojue/ecapture/pull/987
* fix: warn when --pid/--uid filters are silently ignored on kernel < 5.2 by @Copilot in https://github.com/gojue/ecapture/pull/988
* fix(ci): fix PR comment workflow not running for fork PRs by @cfc4n in https://github.com/gojue/ecapture/pull/983

## New Contributors
* @Xeonacid made their first contribution in https://github.com/gojue/ecapture/pull/987

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.2.2...v2.3.0
<hr>

# v2.2.2 (2026-04-12)

## What's Changed

* fix: cgroup filtering support for TC hook and GoTLS uprobe by @cfc4n in https://github.com/gojue/ecapture/pull/979

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.2.1...v2.2.2
<hr>

# v2.2.1 (2026-04-06)

## What's Changed

* fix: auto-detect active network interface for Android e2e PCAP mode by @cfc4n in https://github.com/gojue/ecapture/pull/976
* feat: restore --cgroup_path CLI parameter for tls subcommand by @cfc4n in https://github.com/gojue/ecapture/pull/975

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.2.0...v2.2.1
<hr>

# v2.2.0 (2026-03-29)

## What's Changed

* fix(pcapwriter): serialize DSB keylog writes and fix race condition in Close() by @cfc4n in https://github.com/gojue/ecapture/pull/971
* refactor(kern): deduplicate headers, unify style, translate comments to English by @cfc4n in https://github.com/gojue/ecapture/pull/970
* fix(e2e): fix test failures and improve test reliability by @cfc4n in https://github.com/gojue/ecapture/pull/972
* docs: add AGENTS.md for AI coding agent guidance by @cfc4n in https://github.com/gojue/ecapture/pull/969
* chore: add Devin DeepWiki configuration by @cfc4n in https://github.com/gojue/ecapture/pull/968

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.1.0...v2.2.0
<hr>

# v2.1.0 (2026-03-28)

## What's Changed

### ✨ New Features
* feat: gotls Get tuple information by @zenyanle in https://github.com/gojue/ecapture/pull/960

### 🐛 Bug Fixes & Improvements
* Fix ecaptureQ remote mode: wire event writer to probe dispatcher by @Copilot in https://github.com/gojue/ecapture/pull/964

### 📚 Documentation
* feat: enhance documentation with security and operations guidelines by @cfc4n in https://github.com/gojue/ecapture/pull/966

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.0.1...v2.1.0
<hr>

# v2.0.1 (2026-03-22)

## What's Changed

### ✨ New Features
* feat(gotls): add fd extraction from tls.Conn for connection tuple support by @zenyanle in https://github.com/gojue/ecapture/pull/947

### 🐛 Bug Fixes & Improvements
* fix: GoVersion After function logic error by @Carl Chen in https://github.com/gojue/ecapture/pull/932
* fix: correct ConnDataEvent Saddr/Daddr size from [32]byte to [16]byte to match C struct by @Copilot in https://github.com/gojue/ecapture/pull/954
* fix: improve DNS resolution for Android emulator by using custom DNS server by @cfc4n in https://github.com/gojue/ecapture/pull/957

### 🧪 Testing
* fix: adjust test counting logic to handle skipped tests in android_tls_e2e_test.sh by @Copilot in https://github.com/gojue/ecapture/pull/963

## New Contributors
* @Carl Chen made their first contribution in https://github.com/gojue/ecapture/pull/932

**Full Changelog**: https://github.com/gojue/ecapture/compare/v2.0.0...v2.0.1
<hr>

# v2.0.0 (2026-03-14)

## What's Changed

### ⚠️ Breaking Changes
* **Architecture refactoring**: Completely migrated from the legacy `user/` directory to the new `internal/probe` standardized architecture. The old `user/` directory has been deleted. (#911, #912, #913, #914)
* **Build tag rename**: Build tag `androidgki` has been renamed to `ecap_android`. (#930)
* **eBPF bytecode directory**: eBPF bytecode assets have been relocated to `ebpfassets/` directory structure.

### 🏗️ Architecture Refactoring (v2 Foundation)
* Implement clean architecture foundation — Phase 3 complete + Phase 4 Plan B: All simple probes migrated (Bash, Zsh, MySQL, Postgres) by @Copilot in https://github.com/gojue/ecapture/pull/911
* feat: Phase 4 TLS probe refactoring — Complete all libraries (OpenSSL, GnuTLS, NSPR, GoTLS) with multi-mode support and factory registration by @Copilot in https://github.com/gojue/ecapture/pull/912
* Complete eCapture v2 Architecture Refactoring (Phases 5-7): E2E Tests, Deprecation, Migration Guide, Complete eBPF Code Migration, and CLI Integration Plan by @Copilot in https://github.com/gojue/ecapture/pull/913
* Complete migration to `internal/probe` architecture: CLI commands, eCaptureQ HTTP server, eBPF bytecode directory, and `user/` directory deletion (8/8 probes) by @Copilot in https://github.com/gojue/ecapture/pull/914
* Refactor `pkg/event_processor` to remove user/event dependency and fix CLI compilation by @Copilot in https://github.com/gojue/ecapture/pull/915
* Refactor gotls probe to follow standardized architecture pattern by @Copilot in https://github.com/gojue/ecapture/pull/916
* Refactor OpenSSL probe to follow standardized architecture pattern by @Copilot in https://github.com/gojue/ecapture/pull/917
* refactor(nspr): Complete probe refactoring to standardized architecture by @Copilot in https://github.com/gojue/ecapture/pull/918
* refactor: Refactor the event dispatcher setup and probe initialization process by @cfc4n in https://github.com/gojue/ecapture/pull/924
* refactor: migrate build tag from `androidgki` to `ecap_android` by @cfc4n in https://github.com/gojue/ecapture/pull/930

### ✨ New Features
* feat: add ELF path configuration and refactor eBPF filename handling in GoTLS probe by @cfc4n
* feat: implement logger writer and enhance output handling in various components by @cfc4n in https://github.com/gojue/ecapture/pull/925
* feat: implement buffered pcapng packet writing with interface metadata and improved closure handling by @cfc4n in https://github.com/gojue/ecapture/pull/928
* feat: Optimize GoTLS event handling, enhance OpenSSL configuration (including Android support), and add configuration validation by @cfc4n in https://github.com/gojue/ecapture/pull/936
* feat: add connection event handling and enhance TLS event structure with additional fields by @cfc4n in https://github.com/gojue/ecapture/pull/938

### 🐛 Bug Fixes & Improvements
* refactor: rename documentation files and update capture mode handling in configuration by @cfc4n in https://github.com/gojue/ecapture/pull/923
* refactor: rename Chinese documentation files and update links in README by @cfc4n in https://github.com/gojue/ecapture/pull/927
* Fix E2E test failures: Android arch detection, missing curl fallback, keylog test tolerance by @Copilot in https://github.com/gojue/ecapture/pull/944
* Revert non-tag changes, keep ebpfassets/dynamic, minimally fix unit tests by @cfc4n in https://github.com/gojue/ecapture/pull/945

### 🧪 Testing
* Add comprehensive E2E test suite with 72+ scenarios covering all modules by @Copilot in https://github.com/gojue/ecapture/pull/919

### 🔧 CI/CD & Tooling
* feat: enhance release workflow with pre-release detection and Docker tagging by @cfc4n
* docs: add comprehensive documentation for eCapture project and update compilation references by @cfc4n

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.5.2...v2.0.0
<hr>

# v1.5.2 (2025-12-27)

## What's Changed
* add entry for android 16 by @jeromekleinen in https://github.com/gojue/ecapture/pull/899
* comment out early returns in SSL_write by @jeromekleinen in https://github.com/gojue/ecapture/pull/903
* Optimized the FD fetch logic of openssl by @cfc4n in https://github.com/gojue/ecapture/pull/905
* feat(gotls):  support Go binaries built with -ldflags="-s -w" by @wocaolideTwistzz in https://github.com/gojue/ecapture/pull/907
* refactor: remove kernel version detect for less than 5.2 by @cfc4n in https://github.com/gojue/ecapture/pull/906

## New Contributors
* @jeromekleinen made their first contribution in https://github.com/gojue/ecapture/pull/899
* @wocaolideTwistzz made their first contribution in https://github.com/gojue/ecapture/pull/907

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.5.1...v1.5.2
<hr>

# v1.5.1 (2025-12-07)

## What's Changed
* fix (iworker): handle empty payload and ignore EOF error in parser write. by @cfc4n in https://github.com/gojue/ecapture/pull/897

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.5.0...v1.5.1
<hr>

# v1.5.0 (2025-12-07)

## What's Changed
* feat: support OpenSSL 3.5.4 by @namoen0301 in https://github.com/gojue/ecapture/pull/857
* build(deps): bump golang.org/x/crypto from 0.38.0 to 0.45.0 by @dependabot[bot] in https://github.com/gojue/ecapture/pull/864
* Add protobuf-based WebSocket client example and fix ecaptureq documentation by @Copilot in https://github.com/gojue/ecapture/pull/868
* docs: update READMEs with protobuf protocol links and refactor visualizer docs by @zenyanle in https://github.com/gojue/ecapture/pull/869
* feat: add eCapture Issue Responder template for Copilot Agent. by @cfc4n in https://github.com/gojue/ecapture/pull/873
* feat:  add eCapture PR  Agent Profile. by @cfc4n in https://github.com/gojue/ecapture/pull/878
* fix: prevent nil pointer panic in gnutls probe when setup fails by @Copilot in https://github.com/gojue/ecapture/pull/879
* bugfix(gotls_kern): use actual data_len while reading payload by @h0x0er in https://github.com/gojue/ecapture/pull/882
* fix(ecaptureq): adjust heartbeat frequency and trigger immediate ping by @zenyanle in https://github.com/gojue/ecapture/pull/884
* feat: add support for BoringSSL on Android 16 with updated offsets by @cfc4n in https://github.com/gojue/ecapture/pull/885
* Fix HTTP/2 parser logging spurious "unexpected EOF" errors during TLS capture by @Copilot in https://github.com/gojue/ecapture/pull/886
* feat: add e2e testing framework and multiple HTTPS client examples by @cfc4n in https://github.com/gojue/ecapture/pull/887
* Add comprehensive e2e tests for TLS, GnuTLS, and GoTLS modules with CI integration by @Copilot in https://github.com/gojue/ecapture/pull/888
* feat: add remote configuration update API documentation and event forwarding details by @cfc4n in https://github.com/gojue/ecapture/pull/889
* Enhance e2e tests with content verification and multi-mode coverage by @Copilot in https://github.com/gojue/ecapture/pull/890
* fix(gotls): correct event output logic and support protobuf by @zenyanle in https://github.com/gojue/ecapture/pull/891
* fix: simplify PR comment condition to trigger on all pull requests by @cfc4n in https://github.com/gojue/ecapture/pull/894

## New Contributors
* @namoen0301 made their first contribution in https://github.com/gojue/ecapture/pull/857

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.4.3...v1.5.0
<hr>

# v1.4.3 (2025-10-12)

## What's Changed
* fix: resolve kernel 4.19 compatibility issue with .rodata maps in eBPF bytecode by @Copilot in https://github.com/gojue/ecapture/pull/846
* bugfix: keep nanoseconds precision for timestamps by @h0x0er in https://github.com/gojue/ecapture/pull/850
* Refactor: Migrate Agent-Server Communication Protocol to Protobuf by @zenyanle in https://github.com/gojue/ecapture/pull/851
* bugfix: update permissions and improve error handling in PR comment workflow by @cfc4n in https://github.com/gojue/ecapture/pull/853
* feat: update eCapture logo and enhance eCaptureQ GUI application section in README files by @cfc4n in https://github.com/gojue/ecapture/pull/854

## New Contributors
* @Copilot made their first contribution in https://github.com/gojue/ecapture/pull/846

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.4.2...v1.4.3
<hr>

# v1.4.2 (2025-09-27)

## What's Changed
* feat: add eCaptureQ GUI application documentation in English, Chinese… by @cfc4n in https://github.com/gojue/ecapture/pull/836
* kern/gotls_kern: refactored event creation logic by @h0x0er in https://github.com/gojue/ecapture/pull/839
* feat: enhance PR build debug workflow with permissions and detailed completion message by @cfc4n in https://github.com/gojue/ecapture/pull/843


**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.4.1...v1.4.2
<hr>

# v1.4.1 (2025-08-23)

## What's Changed
* fix: refactor event logging to use new CollectorWriter and improve error handling by @cfc4n in https://github.com/gojue/ecapture/pull/821
* typo: comment in cmd packages by @webfrogs in https://github.com/gojue/ecapture/pull/827
* bugfix: support keylog mode for OpenSSL 3.0.12 by @foxayy in https://github.com/gojue/ecapture/pull/826
* feat: update Go version to 1.24.6 across multiple configuration files by @cfc4n in https://github.com/gojue/ecapture/pull/828

## New Contributors
* @webfrogs made their first contribution in https://github.com/gojue/ecapture/pull/827

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.4.0...v1.4.1
<hr>

# v1.4.0 (2025-08-11)

## What's Changed

* feat: implement WebSocket client and server for log transmission by @cfc4n
  in https://github.com/gojue/ecapture/pull/806
* Fix: Correctly resolve relative paths in /etc/ld.so.conf by @foxayy in https://github.com/gojue/ecapture/pull/808
* fix: missing trailing bytes for some keys in gotls keylog by @yhlooo in https://github.com/gojue/ecapture/pull/812
* feat: add WebSocket server and PacketData structure for log handling by @cfc4n
  in https://github.com/gojue/ecapture/pull/810
* feat: refactor event types to use unified Type structure across events by @cfc4n
  in https://github.com/gojue/ecapture/pull/814
* feat: add GitHub Actions workflow for PR debug builds and artifact uploads by @cfc4n
  in https://github.com/gojue/ecapture/pull/815
* fix: update GitHub Actions workflow for PR debug builds and artifact uploads by @cfc4n
  in https://github.com/gojue/ecapture/pull/817
* fix: correct return statements and improve error handling in BoringSSL by @cfc4n
  in https://github.com/gojue/ecapture/pull/816
* feat: implement OpenSSL version downgrade logic and improve logging by @cfc4n
  in https://github.com/gojue/ecapture/pull/819
* feat: update OpenSSL version offsets for 3.0, 3.2, 3.3, 3.4, and 3.5 by @cfc4n
  in https://github.com/gojue/ecapture/pull/820

## New Contributors

* @foxayy made their first contribution in https://github.com/gojue/ecapture/pull/808
* @yhlooo made their first contribution in https://github.com/gojue/ecapture/pull/812

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.3.1...v1.4.0
<hr>

# v1.3.1 (2025-06-29)

## What's Changed

* fix: share same hpack decoder for one tuple connect #744 by @chilli13 in https://github.com/gojue/ecapture/pull/798
* fix: Improve bash path detection and correct probe attachment by @zenyanle
  in https://github.com/gojue/ecapture/pull/805

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.3.0...v1.3.1
<hr>

# v1.3.0 (2025-06-22)

## What's Changed

* feat: enhance BPF core read macros and add new utility functions by @cfc4n
  in https://github.com/gojue/ecapture/pull/797
* feat: support gnutls early secret by @yuweizzz in https://github.com/gojue/ecapture/pull/801
* fix: keylog lost in openssl by @yuweizzz in https://github.com/gojue/ecapture/pull/802

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.2.0...v1.3.0
<hr>

# v1.2.0 (2025-06-14)

## What's Changed

* feat: add JetBrains logo and acknowledgements to README files by @cfc4n in https://github.com/gojue/ecapture/pull/793
* feat: Implement dual lifecycle management for eventWorker by @zenyanle in https://github.com/gojue/ecapture/pull/785
* rorate: add eventroratesize, eventroratetime to support file rorate #720 by @chilli13
  in https://github.com/gojue/ecapture/pull/794
* feat: define early_secret in SSL structures for enhanced security by @cfc4n
  in https://github.com/gojue/ecapture/pull/792

## New Contributors

* @zenyanle made their first contribution in https://github.com/gojue/ecapture/pull/785

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.1.0...v1.2.0<hr>

# v1.1.0 (2025-05-30)

## What's Changed

* feat: allow capture icmp protocol by @yuweizzz in https://github.com/gojue/ecapture/pull/779
* opt: redesign the truncate effect logic to reduce memory cost in text mode #718 by @chilli13
  in https://github.com/gojue/ecapture/pull/775
* fix: clean up SSLDataEvent string methods and improve logging #776 by @cfc4n
  in https://github.com/gojue/ecapture/pull/777
* fix: improve logging for truncated events and update string formatting by @cfc4n
  in https://github.com/gojue/ecapture/pull/780
* feat: support openssl version 3.5.0 #783 by @chilli13 in https://github.com/gojue/ecapture/pull/787
* fix: avoid writing empty decryption secrets block in savePcapng method by @cfc4n
  in https://github.com/gojue/ecapture/pull/786

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.0.2...v1.1.0
<hr>

# v1.0.2 (2025-05-03)

## What's Changed

* feat: add support for OpenSSL 3.3.3 and 3.4.1, update version mappings by @cfc4n
  in https://github.com/gojue/ecapture/pull/769

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.0.1...v1.0.2
<hr>

# v1.0.1 (2025-04-08)

## What's Changed

* fix: update clang version to 10 in installation scripts by @cfc4n in https://github.com/gojue/ecapture/pull/758
* refactor: support loopback interface, remove loopback device checks from pcap probe files by @cfc4n
  in https://github.com/gojue/ecapture/pull/762

**Full Changelog**: https://github.com/gojue/ecapture/compare/v1.0.0...v1.0.1
<hr>

# v1.0.0 Stable Versions (2025-03-25)

## 🚀 eCapture Features Overview

eCapture is a powerful network traffic capture and decryption tool focusing on TLS/SSL protocol transparency and
analysis. It supports multiple protocols and architectures, providing efficient and flexible capture and decryption
capabilities.

---

### Core Features

1. **Multi-Protocol Support**

- Supports TLS, gnutls, nss, openssl, and other encryption protocols, compatible with different versions of SSL/TLS
  implementations.

2. **Smart Packet Capture**

- Based on eBPF technology, enabling efficient network data capture and protocol parsing. Supports IPv4, IPv6 dual-stack
  and 4-tuple filtering.

3. **Master Key Capture**

- Supports TLS 1.2 and 1.3 protocol master key capture. Integrates with Wireshark for decryption, allowing direct
  viewing of encrypted traffic in plain text.

4. **Modular Architecture**

- Modular design allows for easy extension and flexible configuration of different protocol modules.

5. **Cross-Platform Support**

- Supports Linux, Android, and other platforms, compatible with ARM64 and x86 architectures, adapting to different
  environments.

---

### Features

- **Automation**  
  Automatically detects SSL/TLS library versions, intelligently identifies CO-RE and non-CO-RE modes, optimizes memory
  usage.

- **Flexible Configuration**  
  Supports custom filters, log files, decryption modes (keylog, pcap, text), and multiple output formats.

- **High Performance**  
  High-efficiency data processing based on eBPF, supports large-scale concurrent captures and long-term packet
  capturing.

- **Strong Compatibility**  
  Supports multiple SSL/TLS library versions, including openssl 1.1.1, 3.0.x, boringssl, etc.

- **Extensibility**  
  Provides Wireshark plugin support for easy data analysis and visualization.

---

### Technical Advantages

- **eBPF Engine**  
  Utilizes advanced eBPF technology to improve capture and decryption efficiency, reducing system resource usage.

- **Modular Architecture**  
  Core functionality is modularized for easy extension and maintenance.

- **Intelligence**  
  Automatically detects the runtime environment and intelligently adapts to different protocols and architectures.

---

### Application Scenarios

1. **Network Debugging**  
   Real-time capture and decryption of TLS/SSL traffic to assist in development and debugging.

2. **Security Analysis**  
   Analyze encrypted communications to identify potential security vulnerabilities.

3. **Protocol Research**  
   Study TLS/SSL protocol implementations and analyze traffic characteristics.

4. **Monitoring and Auditing**  
   Monitor network communications, record, and audit sensitive operations.

### Links

1. [eCapture旁观者](https://ecapture.cc)
2. [eCapture Github](https://github.com/gojue/ecapture)
3. 微信公众号
   ![ecapture-wechat](./images/wechat_gzhh.png)

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.9.5...v1.0.0
<hr>

# v0.9.5 (2025-03-08)

## What's Changed

* fix: incorrect stream id in http2 protocol data frame by @yuweizzz in https://github.com/gojue/ecapture/pull/737
* Fix: #740, the bug of incomplete SSL data for excessively long lengths. by @cfc4n
  in https://github.com/gojue/ecapture/pull/742
* improve: provide opts to set the truncate size in text mode to reduce memory cost by @yuweizzz
  in https://github.com/gojue/ecapture/pull/731
* improve: handle COMPRESSION_ERROR to reduce the error log displayed by @yuweizzz
  in https://github.com/gojue/ecapture/pull/745
* fix: #739 the tuple to be unreachable. by @cfc4n in https://github.com/gojue/ecapture/pull/741
* improve: add frame length by @yuweizzz in https://github.com/gojue/ecapture/pull/748

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.9.4...v0.9.5
<hr>

# v0.9.4 (2025-02-16)

## What's Changed

* feat(boringssl): add support Android15 BoringSSL by @cfc4n in https://github.com/gojue/ecapture/pull/723
* feat: support ipv6 4-tuple  (#724) by @chilli13 in https://github.com/gojue/ecapture/pull/728
* improve: include a stream id field when parse http2 event by @yuweizzz in https://github.com/gojue/ecapture/pull/734
* tuple: bugfix for tuple ipv4 dst ip info by @chilli13 in https://github.com/gojue/ecapture/pull/735

## New Contributors

* @chilli13 made their first contribution in https://github.com/gojue/ecapture/pull/728

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.9.3...v0.9.4
<hr>

# v0.9.3 (2025-01-18)
## What's Changed

* fix(make): improve error handling and clean target logic in Makefile by @cfc4n
  in https://github.com/gojue/ecapture/pull/713
* fix: incorrect CAP_BPF check method by @hengyoush in https://github.com/gojue/ecapture/pull/715
* feat(ci): update GitHub Action runners with Linux arm64 host by @cfc4n in https://github.com/gojue/ecapture/pull/722

## New Contributors

* @hengyoush made their first contribution in https://github.com/gojue/ecapture/pull/715

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.9.2...v0.9.3
<hr>

# v0.9.2 (2024-12-29)

## What's Changed

* Limit GitHub action serialization and increase CI caching function by @cfc4n
  in https://github.com/gojue/ecapture/pull/698
* fix : add openssl_3_1_0 target by @cuijing90 in https://github.com/gojue/ecapture/pull/704
* performance: use first h2 frame header detect instead of read first frame from whole payload by @yuweizzz
  in https://github.com/gojue/ecapture/pull/705
* fix #697, When building in nocore mode, use only non-core bytecode les by default. by @cfc4n
  in https://github.com/gojue/ecapture/pull/708
* fix: check CAP_BPF by capget syscall by @Asphaltt in https://github.com/gojue/ecapture/pull/707
* fixed the issue of missing cross-compilation environment. by @cfc4n in https://github.com/gojue/ecapture/pull/709
* fix(ci): fix github action release notes generation by @cfc4n in https://github.com/gojue/ecapture/pull/710

## New Contributors

* @cuijing90 made their first contribution in https://github.com/gojue/ecapture/pull/704

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.9.1...v0.9.2
<hr>

# v0.9.1 (2024-12-18)

## What's Changed

* fix: invalid indirect read from stack by @Asphaltt in https://github.com/gojue/ecapture/pull/694
* fix: use other hooks to probe 5-tuple by @Asphaltt in https://github.com/gojue/ecapture/pull/695

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.9.0...v0.9.1
<hr>

# v0.9.0 (2024-12-15)

## What's Changed

* fix: pcap filter not work as expected by @yuweizzz in https://github.com/gojue/ecapture/pull/680
* feat support capture zsh command by @SenberHu in https://github.com/gojue/ecapture/pull/683
* feat: detect CAP_BPF by @Asphaltt in https://github.com/gojue/ecapture/pull/681
* feat: Enrich addr info with remote addr info by @Asphaltt in https://github.com/gojue/ecapture/pull/684
* fix ecapture docker images CVE-2024-24790 by @cfc4n in https://github.com/gojue/ecapture/pull/687
* fix #685, the Processor print "incoming chan is full",and exit. by @cfc4n
  in https://github.com/gojue/ecapture/pull/686
* feat: Support for new version detection feature. by @cfc4n in https://github.com/gojue/ecapture/pull/688
* build(deps): bump golang.org/x/crypto from 0.23.0 to 0.31.0 by @dependabot
  in https://github.com/gojue/ecapture/pull/690
* feat: Clean map when destroy socket by @Asphaltt in https://github.com/gojue/ecapture/pull/691

## New Contributors

* @SenberHu made their first contribution in https://github.com/gojue/ecapture/pull/683

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.12...v0.9.0
<hr>

# v0.8.12 (2024-12-02)

## What's Changed

* Fix the version number string cannot be found in the dynamic library of boringssl. by @cfc4n
  in https://github.com/gojue/ecapture/pull/679

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.11...v0.8.12
<hr>

# v0.8.11 (2024-12-01)
## What's Changed

* fix(user/module): read version from libcrypto.so by @xxxxxliil in https://github.com/gojue/ecapture/pull/661
* fix MariaDB typo in README.md by @robertsilen in https://github.com/gojue/ecapture/pull/672
* Add a reminder for failure when hooking libnss3.so. by @cfc4n in https://github.com/gojue/ecapture/pull/677

## New Contributors

* @robertsilen made their first contribution in https://github.com/gojue/ecapture/pull/672

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.10...v0.8.11
<hr>

# v0.8.10 (2024-11-16)
## What's Changed

* feat(user/module): add ossl version 3.4.0 support by @xxxxxliil in https://github.com/gojue/ecapture/pull/660
* docs: fix jp translation by @ame-yu in https://github.com/gojue/ecapture/pull/663
* feat: support keylog and pcap mode in gnutls by @yuweizzz in https://github.com/gojue/ecapture/pull/654
* Fix the parameter error issue of the uprobe type hook. by @cfc4n in https://github.com/gojue/ecapture/pull/665
* chore: remove unused flags `BuildRequires` in rpmBuild.spec by @cfc4n in https://github.com/gojue/ecapture/pull/666
* builder: fix init script fails to run on ubuntu 24.04 system #667 by @cfc4n
  in https://github.com/gojue/ecapture/pull/668

## New Contributors

* @ame-yu made their first contribution in https://github.com/gojue/ecapture/pull/663

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.9...v0.8.10
<hr>

# v0.8.9 (2024-10-26)

## What's Changed

* typo: 3中 --> 3种 by @CC11001100 in https://github.com/gojue/ecapture/pull/641
* fix: SSLDataEvent's fd is 0 Error by @yuweizzz in https://github.com/gojue/ecapture/pull/642
* fix: couldn't find bpf bytecode file error by @yuweizzz in https://github.com/gojue/ecapture/pull/650

## New Contributors

* @CC11001100 made their first contribution in https://github.com/gojue/ecapture/pull/641

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.8...v0.8.9

# v0.8.8 (2024-10-09)
## What's Changed

* Fix the bug that the arm64 version cannot work (#649) by @cfc4n in https://github.com/gojue/ecapture/pull/648
* builder: docerk build error: header not found by @cfc4n in https://github.com/gojue/ecapture/pull/648

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.7...v0.8.8
<hr>

# v0.8.7 (2024-10-07)
## What's Changed

* feat: remove tcp packet limitation by @yuweizzz in https://github.com/gojue/ecapture/pull/619
* kern: support openssl 3.3.2/3.2.3/3.1.7/3.0.15 by @cfc4n in https://github.com/gojue/ecapture/pull/624
* workflows: update linux source tgz file version. by @cfc4n in https://github.com/gojue/ecapture/pull/644
* fix the issue with retrieving the return value of the Read function in the Golang TLS module. by @cfc4n
  in https://github.com/gojue/ecapture/pull/646

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.6...v0.8.7
<hr>

# v0.8.6 (2024-09-06)
## What's Changed

* GitHub action codecov by @cfc4n in https://github.com/gojue/ecapture/pull/594
* fix: fix undeclared identifier error when make in debug mode by @yuweizzz
  in https://github.com/gojue/ecapture/pull/593
* user: adjusted the timing of the display of the kernel version is too low by @cfc4n
  in https://github.com/gojue/ecapture/pull/607
* kern: support uid/pid filter in ebpf TC hook. by @cfc4n in https://github.com/gojue/ecapture/pull/606
* fix: fallback to default version with warn by @xxxxxliil in https://github.com/gojue/ecapture/pull/613
* chore: Use `-tags 'netgo'` in bulding process to avoid SIGSEGV because of the different version of glibc in dfferent
  Linux distros by @Zheaoli in https://github.com/gojue/ecapture/pull/616

## New Contributors

* @xxxxxliil made their first contribution in https://github.com/gojue/ecapture/pull/613
* @Zheaoli made their first contribution in https://github.com/gojue/ecapture/pull/616

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.5...v0.8.6
<hr>

# v0.8.5 (2024-08-19)
## What's Changed
* feat: parse http2 data in text mode by @yuweizzz in https://github.com/gojue/ecapture/pull/580
* pkg: add http2 request/response unit test. by @cfc4n in https://github.com/gojue/ecapture/pull/583
* feat: allow capture ipv6 packet by @yuweizzz in https://github.com/gojue/ecapture/pull/586
* workflows: remove Qodana CI workflow. by @cfc4n in https://github.com/gojue/ecapture/pull/589
* Constant parameter notice by @cfc4n in https://github.com/gojue/ecapture/pull/591
* user: split loggers, which are divided into loggers and event collectors by @cfc4n in https://github.com/gojue/ecapture/pull/592

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.4...v0.8.5
<hr>

# v0.8.4 (2024-07-09)
## What's Changed
* add possible linux kernel config path by @w568w in https://github.com/gojue/ecapture/pull/561
* workflows: add Qodana by @cfc4n in https://github.com/gojue/ecapture/pull/563
* fix create output.log failed. by @cfc4n in https://github.com/gojue/ecapture/pull/566
* pkg: fix send on closed channel by @cfc4n in https://github.com/gojue/ecapture/pull/567
* fix: DumpResponse error in HEAD request by @yuweizzz in https://github.com/gojue/ecapture/pull/572
* fix: truncated body dump error by @yuweizzz in https://github.com/gojue/ecapture/pull/573
* kern: support openssl 3.3.* by @cfc4n in https://github.com/gojue/ecapture/pull/575
* kern: Adjust the timing of key acquisition to distinguish between TLS by @cfc4n in https://github.com/gojue/ecapture/pull/576

## New Contributors
* @w568w made their first contribution in https://github.com/gojue/ecapture/pull/561
* @yuweizzz made their first contribution in https://github.com/gojue/ecapture/pull/572

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.3...v0.8.4
<hr>

# v0.8.3 (2024-06-01)
## What's Changed
* user: fix #553, `hashLen` is not allowed to be more than 64 bytes by @cfc4n in https://github.com/gojue/ecapture/pull/554
* cli: update docker usage by @cfc4n in https://github.com/gojue/ecapture/pull/556
* kern: Support for the non-Android boringssl library has been added. by @cfc4n in https://github.com/gojue/ecapture/pull/555
* user: format clientRandom string in gotls module by @cfc4n in https://github.com/gojue/ecapture/pull/557
* cli: support logger level by @cfc4n in https://github.com/gojue/ecapture/pull/558
* use kprobe/__sys_connect inseated uprobe/connect. by @cfc4n in https://github.com/gojue/ecapture/pull/559


**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.2...v0.8.3
<hr>

# v0.8.2 (2024-05-19)
## What's Changed
* android version compilation has failed. by @cfc4n in https://github.com/gojue/ecapture/pull/548

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.1...v0.8.2
<hr>

# v0.8.1 (2024-05-19)
## What's Changed
* makefile: Optimized the generation mechanism of kernel header files by @cfc4n in https://github.com/gojue/ecapture/pull/536
* add dockerfile by @sancppp in https://github.com/gojue/ecapture/pull/537
* cli: Use a formatted logger rs/zerolog by @cfc4n in https://github.com/gojue/ecapture/pull/539
* utils: supported openssl 1.1.1w, 3.0.13, 3.1.5, 3.2.1 by @cfc4n in https://github.com/gojue/ecapture/pull/540
* BPF name should be appended after _core/_noncore by @darren in https://github.com/gojue/ecapture/pull/545
* user: fixed #542, masterkey being written to pcapng multiple times. by @cfc4n in https://github.com/gojue/ecapture/pull/546
* user:  prepare for service-oriented architecture. by @cfc4n in https://github.com/gojue/ecapture/pull/541

## New Contributors
* @darren made their first contribution in https://github.com/gojue/ecapture/pull/545

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.8.0...v0.8.1
<hr>

# v0.8.0 (2024-05-04)
## 🚀 Breaking Changes
- for User: No need to distinguish between CO-RE and non-CO-RE versions, automatically identified by eCapture.
  - 无需区分CO-RE和non-CO-RE版本，由eCapture自动识别。
- for Developer: Supports cross-compilation for both amd64 and arm64 CPU architectures, building CO-RE and non-CO-RE versions respectively.
  - 支持在amd64\arm64两个CPU架构下的交叉编译，分别构建CO-RE和non-CO-RE版本

## What's Changed
* chore: rename ecapture module name. by @cfc4n in https://github.com/gojue/ecapture/pull/530
* Fix keylog mode not working correctly on certain OpenSSL versions by @AmazingPP in https://github.com/gojue/ecapture/pull/534
* feat: support CORE and non-CORE mode in one by @cfc4n in https://github.com/gojue/ecapture/pull/532
* workflows: change steps.get_tags.outputs.VERSION to github.ref_name by @sancppp in https://github.com/gojue/ecapture/pull/535

## New Contributors
* @AmazingPP made their first contribution in https://github.com/gojue/ecapture/pull/534

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.7...v0.8.0
<hr>

# v0.7.7 (2024-04-21)
## What's Changed
* [Fix] get textStart from pclnTable by @wlingze in https://github.com/gojue/ecapture/pull/516
* fix: amd64, offset read error issue for PIE executable. PR #516 by @cfc4n in https://github.com/gojue/ecapture/pull/517
* makefile: used CC=$(CROSS_COMPILE)gcc for CGO compile. by @cfc4n in https://github.com/gojue/ecapture/pull/519
* user: return error when detect openssl version failed. by @cfc4n in https://github.com/gojue/ecapture/pull/521
* user : fixed the invalid address reference of the SSL_in_before symbol OpenSSL 1.0.2k. by @cfc4n in https://github.com/gojue/ecapture/pull/520
* feat: support cross-compilation for workflows. by @cfc4n in https://github.com/gojue/ecapture/pull/523
* readme: improve English README.md translation and add TOCs by @zhoukuncheng in https://github.com/gojue/ecapture/pull/525
* build(deps): bump golang.org/x/net from 0.17.0 to 0.23.0 by @dependabot in https://github.com/gojue/ecapture/pull/528

## New Contributors
* @wlingze made their first contribution in https://github.com/gojue/ecapture/pull/516
* @zhoukuncheng made their first contribution in https://github.com/gojue/ecapture/pull/525

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.6...v0.7.7
<hr>

# v0.7.6 (2024-03-30)
## What's Changed
* fix #500 to avoid potential hang and event loss by @ruitianzhong in https://github.com/gojue/ecapture/pull/501
* fix issue#504 by @sancppp in https://github.com/gojue/ecapture/pull/506
* tentative fix to address bash problem #490 by @ruitianzhong in https://github.com/gojue/ecapture/pull/510
* Fix cant found RET offset in gotls mode. fix #502. by @cfc4n in https://github.com/gojue/ecapture/pull/512


**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.5...v0.7.6
<hr>


# v0.7.5 (2024-03-03)
## What's Changed
* Improve makefile by @cfc4n in https://github.com/gojue/ecapture/pull/488
* Fix: init GoTLSProbe.tcPacketsChan #492 by @ruitianzhong in https://github.com/gojue/ecapture/pull/493
* fix: avoid printing confusing message when input contains special character by @ruitianzhong in https://github.com/gojue/ecapture/pull/495
* correctly update ContentLength for uncompressed response body by @ruitianzhong in https://github.com/gojue/ecapture/pull/498
* add -race flags for `go test` and fix data race warning by @ruitianzhong in https://github.com/gojue/ecapture/pull/499
* openssl: encode the value of fd (ssl->wbio->num) to gen uuid, rather than an unexpected random number by @wuyexkx in https://github.com/gojue/ecapture/pull/494

## New Contributors
* @ruitianzhong made their first contribution in https://github.com/gojue/ecapture/pull/493
* @wuyexkx made their first contribution in https://github.com/gojue/ecapture/pull/494

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.4...v0.7.5
<hr>

# v0.7.4 (2024-02-24)
## 🚀 Breaking Changes
eCapture supports [Pcap Filter Syntax] (https://www.tcpdump.org/manpages/pcap-filter.7.html), and you can use the pcap filter expression to filter network packets like tcpdump.

In the tls\gotls module, when the running mode is 'pcap', the pcap filter expression is supported, which can be set in the last parameter of the command line, for example:

------
eCapture支持[Pcap Filter Syntax](https://www.tcpdump.org/manpages/pcap-filter.7.html)，你可以像tcpdump一样使用pcap filter表达式来过滤网络包。

在tls\gotls模块中，当运行模式为`pcap`时，支持pcap filter表达式，在命令行最后的参数中设定，例如：
```shell
ecapture tls -m pcap -i wlan0 -w save.pcapng host 192.168.1.1 and tcp port 443
```

![](https://github.com/gojue/ecapture/blob/master/images/ecapture-help-v0.8.9.svg)

## What's Changed
* Update probe_bash.go by @sancppp in https://github.com/gojue/ecapture/pull/479
* docs: Optimized the error message in the gotls module.(fix: #482) by @cfc4n in https://github.com/gojue/ecapture/pull/484
* feat: Support pcap-filter expression for pcap mode by @Asphaltt in https://github.com/gojue/ecapture/pull/478
* chore: Pcap filter tidy,support ubuntu arm64 to make libpcap by @cfc4n in https://github.com/gojue/ecapture/pull/487

## New Contributors
* @sancppp made their first contribution in https://github.com/gojue/ecapture/pull/479
* @Asphaltt made their first contribution in https://github.com/gojue/ecapture/pull/478

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.3...v0.7.4
<hr>

# v0.7.3 (2024-01-28)
## What's Changed
* makefile: Optimize the feature list for the Android version by @cfc4n in https://github.com/gojue/ecapture/pull/457
* user: support event processor by @cfc4n in https://github.com/gojue/ecapture/pull/462
* chore: remove refs to deprecated io/ioutil by @testwill in https://github.com/gojue/ecapture/pull/465
* user: fix concurrent map read and map write #467 by @cfc4n in https://github.com/gojue/ecapture/pull/468
* utils: support openssl 3.1.0-3.1.4 and 3.0.9-3.0.12 by @cfc4n in https://github.com/gojue/ecapture/pull/469
* user: imporve dynamic link library path loading logic on aarch64 ubuntu by @cfc4n in https://github.com/gojue/ecapture/pull/470
* user: imporve #463, impact on the performance of the tested program by @cfc4n in https://github.com/gojue/ecapture/pull/471
* kern: support openssl 3.2.x , change ssl_st to ssl_connection_st by @cfc4n in https://github.com/gojue/ecapture/pull/472

## New Contributors
* @testwill made their first contribution in https://github.com/gojue/ecapture/pull/465

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.2...v0.7.3
<hr>

# v0.7.2 (2024-01-01)
## What's Changed
* user: improve pcapng writer, flush every 2s. by @cfc4n in https://github.com/gojue/ecapture/pull/455
* builder: add debian package build script. by @cfc4n in https://github.com/gojue/ecapture/pull/456

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.1...v0.7.2
<hr>

# v0.7.1 (2023-12-23)
## What's Changed
* cli: reduce mapsize to 1024 * PAGESIZE. by @cfc4n in https://github.com/gojue/ecapture/pull/440
* Add optimization in openssl detection logic to consume less memory by @h0x0er in https://github.com/gojue/ecapture/pull/438
* cli: fix nss module panic by @mannkafai in https://github.com/gojue/ecapture/pull/444
* build(deps): bump golang.org/x/crypto from 0.14.0 to 0.17.0 by @dependabot in https://github.com/gojue/ecapture/pull/448
* pkg: support android on docker(redroid). by @cfc4n in https://github.com/gojue/ecapture/pull/453

## New Contributors
* @mannkafai made their first contribution in https://github.com/gojue/ecapture/pull/444

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.7.0...v0.7.1
<hr>

# v0.7.0 (2023-12-03)
## 🚀 Breaking Changes
- Split `nss/gnutls/openssl` into three separate submodules. Corresponding to the `./ecapture nss`, `./ecapture gnutls`, `ecapture tls` commands.
- Support `keylog` mode, equivalent to the functionality of the `SSLKEYLOGFILE` environment variable. Captures SSL/TLS communication keys directly without the need for changes in the target process.
- Refactor the mode parameters supported by the `openssl`(aka tls) module using the `-m`parameter, with values `text`, `pcap`,`keylog`.
  - `pcap` mode: Set with `-m pcap` or `-m pcapng` parameters. When using this mode, it is necessary to specify `--pcapfile` and `-i` parameters. The default value for the `--pcapfile` parameter is `ecapture_openssl.pcapng`.
  - `keylog` mode: Set with `-m keylog` or `-m key` parameters. When using this mode, it is necessary to specify `--keylogfile`, defaulting to `ecapture_masterkey.log`.
  - `text` mode: Default mode when `-m` parameter is unspecified. Outputs all plaintext packets in text form. (As of v0.7.0, no longer captures communication keys, please use `keylog` mode instead.)
- Refactor the mode parameters supported by the `gotls` module, similar to the `openssl` module, without further details.
- Optimize the memory size of eBPF Map, specify with the `--mapsize` parameter, defaulting to 5120 KB.
- Remove the `-w` parameter, use `--pcapfile` parameter instead.
- Change `log-addr` parameter to `logaddr`, with unchanged functionality.

Thanks to the genius idea from @blaisewang.

------
* 将nss/gnutls/openssl拆分为独立的三个子模块。分别对应`./ecapture nss`、`./ecapture gnutls`、`ecapture tls`三个子命令。
* 支持`keylog`模式，等同于`SSLKEYLOGFILE`环境变量的功能，无需目标进程改动，直接捕获SSL/TLS通信密钥。
* 重构`openssl`(aka tls)模块支持的模式参数，使用`-m`参数指定，分别为`text`,`pcap`,`keylog`三个值。
  * `pcap`模式：`-m pcap`或`-m pcapng`参数来设定。当使用本模式时，必需指定`--pcapfile`、`-i`这两个参数才能使用。 其中`--pcapfile`参数的默认值为`ecapture_openssl.pcapng`。
  * `keylog`模式：`-m keylog`或`-m key`参数来设定。当使用本模式时，必需指定`--keylogfile`，默认为`ecapture_masterkey.log`。
  * `text`模式：`-m`参数不指定时，默认为本模式。将以文本形式输出所有的明文数据包。（自v0.7.0起，不再捕获通讯密钥，请使用`keylog`模式代替）
* 重构`gotls`模块支持的模式参数，与`openssl`模块一样，不再赘述。
* 优化eBPF Map的内存大小，使用`--mapsize`参数指定，默认为5120 KB。
* 移除`-w`参数，请使用`--pcapfile`参数代替。
* 更改`log-addr`参数为`logaddr`，功能含义不变。

感谢 @blaisewang 的天才思路。

### Demo of keylog Mode Usage
Using eCapture to capture communication keys in real-time and combining it with tshark for real-time decryption enables the real-time plaintext output of encrypted traffic. The steps are as follows:

使用`eCapture`实时捕获通信密钥，并结合`tshark`实时解密，可以做到实时的加密流量明文输出。步骤如下：

#### Terminal 1
Start the keylog mode of eCapture first.

先启动eCapture的`keylog`模式

```shell
ecapture tls -m keylog --keylogfile=ecapture_masterkey.log
```

### Terminal 2
Start the tshark tool by specifying tls.keylog_file as the captured key file by eCapture, named ecapture_masterkey.

再启动`tshark`工具，指定`tls.keylog_file`为eCapture捕获的密钥文件`ecapture_masterkey`

**http 1.x**
```shell
tshark -o tls.keylog_file:ecapture_masterkey.log -Y http -T fields -e http.file_data -f "port 443" -i eth0
```

**http 2.0**
```shell
tshark -o tls.keylog_file:ecapture_masterkey.log -Y http2 -T fields -e http2.data.data -f "port 443" -i eth0
```
Afterward, any software that uses the eCapture HOOK with OpenSSL libraries can achieve real-time decryption and display of all encrypted communication traffic without requiring any modifications to these software applications.

之后，其他使用`eCapture` HOOK的openssl类库的软件，所有加密通讯的流量，都可以实现实时解密并展示了，无需这些软件做任何改动。

See [issue #432](https://github.com/gojue/ecapture/issues/432) for more detail.

## What's Changed
* ignore connect symbol cant found. by @cfc4n in https://github.com/gojue/ecapture/pull/431
* Add support for stripped go binaries by @h0x0er in https://github.com/gojue/ecapture/pull/426
* splitting gnutls/nss module from tls module lists. by @cfc4n in https://github.com/gojue/ecapture/pull/434
* user: custom mapSize flag. improve memory usage #433 . by @cfc4n in https://github.com/gojue/ecapture/pull/435
* add the `model` flag to distinguish the captured modes, support keylog captured. by @cfc4n in https://github.com/gojue/ecapture/pull/436

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.6.6...v0.7.0

<hr>

# v0.6.6 (2023-11-19)
## What's Changed
* add ubunutu23.04  aarch64 clang-15 into init_env.sh by @BiteFoo in https://github.com/gojue/ecapture/pull/413
* Decode kernel time to user time by @h0x0er in https://github.com/gojue/ecapture/pull/418
* Fix : openssl event output invalid with hex mode  by @cfc4n in https://github.com/gojue/ecapture/pull/421
* user : Set the connect hook as an optional parameter. by @cfc4n in https://github.com/gojue/ecapture/pull/423

## New Contributors
* @BiteFoo made their first contribution in https://github.com/gojue/ecapture/pull/413
* @h0x0er made their first contribution in https://github.com/gojue/ecapture/pull/418

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.6.5...v0.6.6

<hr>

# v0.6.5 (2023-11-11)

## What's Changed
* supports all ports when target_port is set to 0. by @cfc4n in https://github.com/gojue/ecapture/pull/409
* support for the boringssl library on Android 12\13\14. by @cfc4n in https://github.com/gojue/ecapture/pull/410
* update golang version to 1.21 from 1.18 by @cfc4n in https://github.com/gojue/ecapture/pull/412
* 支持所有端口的网络数据捕获(target_port为0时)  by @cfc4n in https://github.com/gojue/ecapture/pull/409
* 在Android 12\13\14上，支持borlingssl类库的明文捕获  by @cfc4n in https://github.com/gojue/ecapture/pull/410
* 更新Golang类库到1.21，cilium/ebpf类库到0.12.3  by @cfc4n in https://github.com/gojue/ecapture/pull/412


**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.6.4...v0.6.5
<hr>

# v0.6.4 (2023-10-15)
## What's Changed
* bugfix: Hook the ssl_set_fd function to get FD. by @cfc4n in https://github.com/gojue/ecapture/pull/399
* build(deps): bump golang.org/x/net from 0.7.0 to 0.17.0 by @dependabot in https://github.com/gojue/ecapture/pull/402
* refactor : Shared Object (so) path load logic by @cfc4n in https://github.com/gojue/ecapture/pull/401
* improve: add missing eBPF maps parameters. by @cfc4n in https://github.com/gojue/ecapture/pull/405

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.6.3...v0.6.4

<hr>

# v0.6.3 (2023-09-27)
## What's Changed
* fix : out of silice range. by @cfc4n in https://github.com/gojue/ecapture/pull/398

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.6.2...v0.6.3

<hr>

# v0.6.2 (2023-09-24)
## What's Changed
* openssl module: add some prompts when the kernel is less than 5.2  by @cfc4n in https://github.com/gojue/ecapture/pull/387
* refactor: removal of deprecated flag support. by @cfc4n in https://github.com/gojue/ecapture/pull/388
* Revert ip address by @cfc4n in https://github.com/gojue/ecapture/pull/391
* fix : OpenSSL's file descriptor is always 0 by @cfc4n in https://github.com/gojue/ecapture/pull/393

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.6.1...v0.6.2

<hr>

# v0.6.1 (2023-07-16)
## What's Changed
* fix #378 , error: use of undeclared identifier 'KBUILD_MODNAME'  by @cfc4n in https://github.com/gojue/ecapture/pull/379
* feat:add openssl 1.1.1u and 3.0.9   by @cfc4n in https://github.com/gojue/ecapture/pull/380

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.6.0...v0.6.1

<hr>

# v0.6.0 (2023-07-02)
## 🚀 Breaking Changes
Associating process information with network packets. usage: `cp utils/ecapture.lua ~/.wireshark/plugins` .
![](images/ecapture-pid.png)
![](images/ecapture-wireshark-lua-plugin.png)

## What's Changed
* code refactoring by @cfc4n in https://github.com/gojue/ecapture/pull/371
* Tls response unexpected eof by @cfc4n in https://github.com/gojue/ecapture/pull/372
* modify func isCOntainerCgroup to isContainerCgroup, and where referenced by @chusyclub in https://github.com/gojue/ecapture/pull/374
* feat: Associate corresponding process information with each network packet. by @cfc4n in https://github.com/gojue/ecapture/pull/376

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.5.3...v0.6.0

<hr>

# v0.5.3 (2023-05-21)
## What's Changed
* user: fixes slice out of range by @cfc4n in https://github.com/gojue/ecapture/pull/366

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.5.2...v0.5.3

<hr>

# v0.5.2 (2023-05-01)
## What's Changed
* add CircleLinux rpm and mannul build support by @bella485 in https://github.com/gojue/ecapture/pull/345
* gomod: update github.com/mdlayher/netlink to v1.7.1 by @cfc4n in https://github.com/gojue/ecapture/pull/348
* use makefile to build rpm by @xjas in https://github.com/gojue/ecapture/pull/344
* fix : DumpResponse error: unexpected EOF  by @cfc4n in https://github.com/gojue/ecapture/pull/349
* bugfix: Error unknown flag gobin (fixes #354 ) by @cfc4n in https://github.com/gojue/ecapture/pull/355
* GitHub actions deprecating by @cfc4n in https://github.com/gojue/ecapture/pull/356
* kern : support gotls request and response by @cfc4n in https://github.com/gojue/ecapture/pull/357
* user: fixes the network card ID cannot be found when writing to a pcapng file. (#347) by @cfc4n in https://github.com/gojue/ecapture/pull/358

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.5.1...v0.5.2

<hr>

# v0.5.1 (2023-04-08)
## What's Changed
* user: add ifname's default value of gotls module. by @cfc4n in https://github.com/gojue/ecapture/pull/332
* kern: fix wrong uid by @lazybetrayer in https://github.com/gojue/ecapture/pull/334
* support rpm build by @xjas in https://github.com/gojue/ecapture/pull/341
* pkg : add proc(go version) unit testing by @cfc4n in https://github.com/gojue/ecapture/pull/342

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.5.0...v0.5.1

<hr>

# v0.5.0 (2023-03-10)

## What's Changed
* fix: typo in the section name by @spacewander in https://github.com/gojue/ecapture/pull/311
* user : increase buffer size of ebpf map. (improve #291 , #314) by @cfc4n in https://github.com/gojue/ecapture/pull/315
* build(deps): bump golang.org/x/net from 0.0.0-20211112202133-69e39bad7dc2 to 0.7.0 by @dependabot in https://github.com/gojue/ecapture/pull/320
* refactor : rename Golang TLS module name to gotls from gossl . by @cfc4n in https://github.com/gojue/ecapture/pull/319
* refactor: Use camel case instead of snake case. by @cfc4n in https://github.com/gojue/ecapture/pull/321
* kern: fix typo in bpf_tracing.h by @eltociear in https://github.com/gojue/ecapture/pull/323
* Add JA readme by @eltociear in https://github.com/gojue/ecapture/pull/324
* Gotls crash : incorrect variable used. (fixes:#322)  by @cfc4n in https://github.com/gojue/ecapture/pull/325
* kern: refactor golang ABI by register and stack. by @cfc4n in https://github.com/gojue/ecapture/pull/326
* feat: add Gotls master secrets module. by @cfc4n in https://github.com/gojue/ecapture/pull/329

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.4.12...v0.5.0

<hr>

# v0.4.12 (2023-02-10)

## What's Changed
* pkg: get GoVersion by `buildinfo` package from ELF (by golang compiled)  (#262) by @cfc4n in https://github.com/gojue/ecapture/pull/295
* docs: fixes supported kernel version on arm64(aarch64).  (#296) by @cfc4n in https://github.com/gojue/ecapture/pull/298
* user: fixes slice bounds out of range bug (#297) by @cfc4n in https://github.com/gojue/ecapture/pull/299
* kern: fixes constant value of type uint64. (#301) by @cfc4n in https://github.com/gojue/ecapture/pull/302
* package: update gojue/ebpfmanager to v0.4.1  by @cfc4n in https://github.com/gojue/ecapture/pull/305
* docs: update README.md by @onism68 in https://github.com/gojue/ecapture/pull/306


**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.4.11...v0.4.12

<hr>

# v0.4.11 (2023-01-07)

## What's Changed
* builder: fix typos (#285) by @cfc4n in https://github.com/gojue/ecapture/pull/286
* Tls 13 masterkey is taken wrong (fixes #283) by @cfc4n in https://github.com/gojue/ecapture/pull/284
* fix(gossl): invalid memory address or nil pointer by @luckymrwang in https://github.com/gojue/ecapture/pull/288


**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.4.10...v0.4.11

<hr>

# v0.4.10 (2022-12-11)

## What's Changed
* builder: add curl shell to install develop environment. by @cfc4n in https://github.com/gojue/ecapture/pull/272
* docs : update minimal kernel version as 4.18 (#274) by @cfc4n in https://github.com/gojue/ecapture/pull/275
* kern: capture https plaintext failed with boringssl TLS 1.3 on android #271 by @cfc4n in https://github.com/gojue/ecapture/pull/279


**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.4.9...v0.4.10

<hr>

# v0.4.9 (2022-11-19)

## What's Changed

* constant value has to be of type uint64 (#261) by @cfc4n in https://github.com/gojue/ecapture/pull/264
* builder: rename android non-core archive file name by @cfc4n in https://github.com/gojue/ecapture/pull/266
* chore(openssl/boringssl): remove redundant calculation by @blaisewang in https://github.com/gojue/ecapture/pull/267
* makefile : support make parallel （#265） by @cfc4n in https://github.com/gojue/ecapture/pull/268
* disable gnutls/nss modules on Android. by @cfc4n in https://github.com/gojue/ecapture/pull/269

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.4.8...v0.4.9

<hr>

# v0.4.8 (2022-11-05)

## Breaking Changes

1. Changed license to Apache License 2.0 from AGPL 3.0.
2. Supported versions of openssl are 1.1.0* , 1.0.2* .
3. Supported minimum version of Clang is 9.0.
4. Added GitHub release action of Android X86_64 binaries(default: non-CORE version).

## What's Changed

* user : Tolower openssl version strings. by @cfc4n in https://github.com/gojue/ecapture/pull/250
* cli : remove other modules on android. by @cfc4n in https://github.com/gojue/ecapture/pull/251
* utils: add eCapture lua script for wireshark plugin. by @cfc4n in https://github.com/gojue/ecapture/pull/248
* feat: updated new openssl version by @cfc4n in https://github.com/gojue/ecapture/pull/255
* feat : support openssl 1.1.0* and 1.0.2* by @cfc4n in https://github.com/gojue/ecapture/pull/257
* fix: Build failed on clang10 (#256) by @cfc4n in https://github.com/gojue/ecapture/pull/258
* docs : Change license to Apache License 2.0 by @cfc4n in https://github.com/gojue/ecapture/pull/259
* workflows :  release Android x86_64 use nocore model. by @cfc4n in https://github.com/gojue/ecapture/pull/260

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.4.7...v0.4.8
<hr>

# v0.4.7 (2022-10-23)

## Breaking Changes
**add `--ssl_version` flag to set the SSL libraries version**
supported ssl libraries version lists:
- openssl 1.1.1* , (1.1.1a - 1.1.1r)
- openssl 3.0.* , (3.0.0 - 3.0.6)
- boringssl 1.1.1

```bash
ecapture tls
ecapture tls --hex --pid=3423
ecapture tls -l save.log --pid=3423
ecapture tls --libssl=/lib/x86_64-linux-gnu/libssl.so.1.1
ecapture tls -w save_3_0_5.pcapng --ssl_version="openssl 3.0.5" --libssl=/lib/x86_64-linux-gnu/libssl.so.3 
ecapture tls -w save_android.pcapng -i wlan0 --libssl=/apex/com.android.conscrypt/lib64/libssl.so --ssl_version="boringssl 1.1.1" --port 443
```


## What's Changed

* feat : support openssl 3.0 @cfc4n in https://github.com/gojue/ecapture/pull/244
* feat: automate openssl offset header file generation @blaisewang in https://github.com/gojue/ecapture/pull/241

<hr>

# v0.4.6 (2022-10-15)

## What's Changed

* user/module : compatiable Linux kernel less or more than 5.2 @cfc4n in https://github.com/gojue/ecapture/pull/238

<hr>

# v0.4.5 (2022-10-10)

## What's Changed

* kern: capture master secrets for tls 1.3 @cfc4n in https://github.com/gojue/ecapture/pull/232

<hr>

# v0.4.4 (2022-10-03)

## What's Changed

* feat: add support TLSv1.3 decryption by @blaisewang in https://github.com/gojue/ecapture/pull/209
* user/module : hex model output. by @cfc4n in https://github.com/gojue/ecapture/pull/220
* user/module : use const for SSL masterKey function hook. by @cfc4n in https://github.com/gojue/ecapture/pull/217
* kern: rodata map not supported on kernel 4.19 or older by @cfc4n in https://github.com/gojue/ecapture/pull/223
* kern: http2 response packet decode failed. by @cfc4n in https://github.com/gojue/ecapture/pull/225

<hr>

# v0.4.3 (2022-09-09)

## What's Changed

* fix: use cipher id to derive secret by @blaisewang in https://github.com/gojue/ecapture/pull/192
* kern: get ssl_session in the `*SSL_get_session()` order . by @cfc4n in https://github.com/gojue/ecapture/pull/193

<hr>

# v0.4.2 (2022-09-04)

## What's Changed

* refactor user package. by @cfc4n in https://github.com/gojue/ecapture/pull/183
* pkg/event_processor: DefaultParser init(). by @cfc4n in https://github.com/gojue/ecapture/pull/186
* Fix: correct ssl_st member offsets by @blaisewang in https://github.com/gojue/ecapture/pull/184
* Boringssl decrypt failed by @cfc4n in https://github.com/gojue/ecapture/pull/188

<hr>

# v0.4.1 (2022-08-21)

## What's Changed

* kern : define variable target_port always. by @cfc4n in https://github.com/gojue/ecapture/pull/157
* workflows : build nocore version for Android default. by @cfc4n in https://github.com/gojue/ecapture/pull/159
* pkg : Ifname default value. by @cfc4n in https://github.com/gojue/ecapture/pull/161
* user : skip loopback network interface by @cfc4n in https://github.com/gojue/ecapture/pull/163
* user : tls models exit gracefully. by @cfc4n in https://github.com/gojue/ecapture/pull/165
* git: ignore .check* files by @blaisewang in https://github.com/gojue/ecapture/pull/168
* pkg : fix config file parse failed, when as gzip format. by @cfc4n in https://github.com/gojue/ecapture/pull/169
* fix gzip read err by @4ft35t in https://github.com/gojue/ecapture/pull/175
* pkg/util/ebpf : add unit testing for kernel CONFIG reader by @cfc4n in https://github.com/gojue/ecapture/pull/176
* user : fix incorrect TimeStamp by @cfc4n in https://github.com/gojue/ecapture/pull/179
* cli/cmd : print version info by @cfc4n in https://github.com/gojue/ecapture/pull/177
* kern : support boringssl offset for Android 12. by @cfc4n in https://github.com/gojue/ecapture/pull/181

<hr>

# v0.4.0 (2022-08-07)

## Breaking Changes

**Support : capture plaintext packet as pcapng files for openssl TLS encryption.**

> **Note:**
>
> Support `Wireshark` to open directly. Do not need to setting up `Master Secrets` files.
>
> Capture `raw packet` by Traffic Control eBPF filter. Added `Master Secrets` information into pcapng
> with `Decryption Secrets Block` (DSB).

> **Warning**
>
> change `loggerFile` flag as `-l` from `-w` , because `-w` is reserved for `Wireshark`, and keep same as `-w`
> for `tcpdump`. use `ecapture -h` for help.
> change `master secrets` filename from `ecapture_masterkey_[pid].log` to `ecapture_masterkey.log`.

## What's Changed

* new feature: capture TLS 1.3 master secret by @cfc4n in https://github.com/gojue/ecapture/pull/143
* user : echo String() or StringHex() by CLI argument. by @cfc4n in https://github.com/gojue/ecapture/pull/149
* cli/cmd : clean up all probe while process exit. (#150) by @cfc4n in https://github.com/gojue/ecapture/pull/151
* save as Pcapng files #145 by @cfc4n in https://github.com/gojue/ecapture/pull/148
* user : Support writing pcapng files with Decryption Secrets Block (DSB). by @cfc4n
  in https://github.com/gojue/ecapture/pull/153

<hr>

# v0.3.0 (2022-07-20)

## Breaking Changes

**Capture TLS master_key ,save to file. Support openssl `1.1.1.X` . `TLS 1.2` .**

Quick Guide:

- use `ecapture` to capture TLS master_key, will save master secret to `ecapture_masterkey_[pid].log`.
- use `tcpdump` to capture and save packets to `xxx.pcapng` file.
- open `xxx.pcapng` file with `wireshark`.
- Setting : `Wireshark` --> `Preferences` -->  `Protocols` --> `TLS` --> `(Pre)-Master-Secret log filename`, select `ecapture_masterkey_[pid].log`.
- Using : right click packet item, select `follow` -> `HTTP Stream` / `HTTP/2 Stream`

## What's Changed

* all : refactor event_processor EventType. by @cfc4n in https://github.com/gojue/ecapture/pull/134
* fixed #138 : You have an error in your yaml syntax on line 79 by @cfc4n in https://github.com/gojue/ecapture/pull/139
* New feature: capture openssl masterkey #27 by @cfc4n in https://github.com/gojue/ecapture/pull/140

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.2.2...v0.3.0

<hr>

# v0.2.2 (2022-07-09)

## What's Changed
* workflows: build failed on aarch 64 ubuntu : 'linux/kconfig.h' file not found #125 by @cfc4n
  in https://github.com/gojue/ecapture/pull/126
* Makefile: shell running,with a unexcepted result: lost DKERNEL_LESS_5_2 on kernel 4.15 #129 by @cfc4n
  in https://github.com/gojue/ecapture/pull/132
* ebpf: remove detection of BPF config when running at container #127 by @cfc4n
  in https://github.com/gojue/ecapture/pull/128

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.2.1...v0.2.2


<hr>

# v0.2.1 (2022-07-05)

## What's Changed

* pkg : fix Kernel config read failed, error:Config not found #117 by @cfc4n
  in https://github.com/gojue/ecapture/pull/123
* user : Clean up unnecessary information. fix #122 by @cfc4n in https://github.com/gojue/ecapture/pull/124

## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.2.0...v0.2.1


<hr>

# v0.2.0 (2022-07-04)

## What's Changed

* Directly search so in search path when /usr/bin/curl is not exist by @tiann
  in https://github.com/gojue/ecapture/pull/97
* Add GitHub Action ：Golangci lint by @cfc4n in https://github.com/gojue/ecapture/pull/99
* Add Chinese name 旁观者. by @cfc4n in https://github.com/gojue/ecapture/pull/103
* build: change tar.gz file path in checksum.txt by @cfc4n in https://github.com/gojue/ecapture/pull/104
* Support Golang HTTPS introspection by @chenhengqi in https://github.com/gojue/ecapture/pull/100
* New Feature: support Android without GKI (kernel version > 4.18) by @cfc4n
  in https://github.com/gojue/ecapture/pull/107
* fixed :#108 tls module cannot to capture payload on Aarch64 kernel 4.18 by @huzai9527
  in https://github.com/gojue/ecapture/pull/109
* fixed #108: ip address lost on aarch64 kernel 4.18 by @cfc4n in https://github.com/gojue/ecapture/pull/111
* New feature: add payload parser. by @cfc4n in https://github.com/gojue/ecapture/pull/113
* document: message friendly by @cfc4n in https://github.com/gojue/ecapture/pull/119

## New Contributors

* @tiann made their first contribution in https://github.com/gojue/ecapture/pull/97
* @chenhengqi made their first contribution in https://github.com/gojue/ecapture/pull/100

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.1.10...v0.2.0

<hr>

# v0.1.10 (2022-06-20)

## What's Changed

* user : fixed bug. #76 libpthread.so not found. by @cfc4n in https://github.com/gojue/ecapture/pull/77
* Support for ARM64 architecture by @cfc4n in https://github.com/gojue/ecapture/pull/75
* fixed: outputing blank text on linux 4.18 #81 by @cfc4n in https://github.com/gojue/ecapture/pull/82
* New feature: update ebpfmanager package to 0.3.0 by @cfc4n in https://github.com/gojue/ecapture/pull/83
* New feature: #80 event filter by uid by @cfc4n in https://github.com/gojue/ecapture/pull/84
* New feature: #85 event filter by uid for module tls by @cfc4n in https://github.com/gojue/ecapture/pull/86
* New feature: #87 support Android GKI by @cfc4n in https://github.com/gojue/ecapture/pull/88
* fixed: #92 github checkout error while a PR sent. by @cfc4n in https://github.com/gojue/ecapture/pull/93
* New Feature: #79 Auto release for android gki by @cfc4n in https://github.com/gojue/ecapture/pull/94
## New Contributors

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.1.9...v0.1.10


<hr>

# v0.1.9 (2022-06-11)

## 🚀 Features

- code refactoring: event dispatcher
  - PR: #58
- add notes for how to use ecapture in other libs
  - PR: #60
-
  * : add TLS/SSL Version info (openssl).

  - PR: #62

## 🐛 Fixes

- Add nosearch argument to skip auto search lib path
  - PR: #70

## What's Changed

* code refactoring: event dispatcher by @cfc4n in https://github.com/gojue/ecapture/pull/58
* add notes for how to use ecapture in other libs by @xjas in https://github.com/gojue/ecapture/pull/60
* add TLS/SSL Version info (openssl). by @cfc4n in https://github.com/gojue/ecapture/pull/62
* Update README.md by @nfsec in https://github.com/gojue/ecapture/pull/63
* fix some typos by @cuishuang in https://github.com/gojue/ecapture/pull/68
* Add nosearch argument to skip auto search lib path by @vincentmli in https://github.com/gojue/ecapture/pull/70

## New Contributors

* @xjas made their first contribution in https://github.com/gojue/ecapture/pull/60
* @nfsec made their first contribution in https://github.com/gojue/ecapture/pull/63
* @cuishuang made their first contribution in https://github.com/gojue/ecapture/pull/68
* @vincentmli made their first contribution in https://github.com/gojue/ecapture/pull/70

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.1.8...v0.1.9

<hr>

# v0.1.8 (2022-05-08)

## What's Changed

* ADD mysqld dispatch_command return value. by @cfc4n in https://github.com/gojue/ecapture/pull/44
* autogen vmlinux header file to compatible current OS by @cfc4n in https://github.com/gojue/ecapture/pull/50
* feat: support postgres query hook by @yihong0618 in https://github.com/gojue/ecapture/pull/51
* added return value of bash module. by @huzai9527 in https://github.com/gojue/ecapture/pull/52
* change bash line size to 256 bytes by @yindex in https://github.com/gojue/ecapture/pull/55
* add errnumber flag for command bash by @huzai9527 in https://github.com/gojue/ecapture/pull/56

## New Contributors

* @huzai9527 made their first contribution in https://github.com/gojue/ecapture/pull/52
* @yindex made their first contribution in https://github.com/gojue/ecapture/pull/55

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.1.7...v0.1.8

<hr>

# v0.1.7 (2022-04-22)

### What's Changed

* user: fix #29 ubuntu21.10 error :connect symbol cant found by @cfc4n in https://github.com/gojue/ecapture/pull/30
* support no co-re version on linux kernel >= 5.2 by @cfc4n in https://github.com/gojue/ecapture/pull/32
* merge two Makefile files. by @cfc4n in https://github.com/gojue/ecapture/pull/33
* images : fix #34 Inaccurate/Confusing Diagrams by @cfc4n in https://github.com/gojue/ecapture/pull/36
* Fix #37 Shared object dependence by @cfc4n in https://github.com/gojue/ecapture/pull/38
* README grammar fix by @chriskaliX in https://github.com/gojue/ecapture/pull/35
* Fix #39 .rodata: map create: read- and write-only maps not supported (requires >= v5.2) by @cfc4n
  in https://github.com/gojue/ecapture/pull/40
* set clang version lower to 9 from 12 by @cfc4n in https://github.com/gojue/ecapture/pull/41

### New Contributors

* @cfc4n made their first contribution in https://github.com/gojue/ecapture/pull/30

**Full Changelog**: https://github.com/gojue/ecapture/compare/v0.1.6...v0.1.7

<hr>

# v0.1.6 (2022-04-07)

- 更新mysqld数据库审计模块
- 更新tls网络捕获模块

## mysqld

- 支持mysql5.7/8.0, MariadDB 10.5+的Mysqld数据库的查询审计。
  - 自动识别mysqld版本 。
  - 自动查找hook的sql 查询函数。

## tls
- 支持openssl的IP地址关联
  - 支持网络IP地址的存储、关联到网络数据中。
  - 支持自定义libpthread.so路径指定（定位connect函数）。

<hr>

# v0.1.5 (2022-03-25)

- 增加mysqld数据库审计模块

## mysqld 模块
- 支持mysql5.6的mariaDB数据库的查询审计
  - 默认path目录为/usr/sbin/mariadb 。
  - 支持function name、offset两个参数自定义。

<hr>

# v0.1.4 (2022-03-22)

- 调整运行环境检测方式
  - 判断BTF支持的方法，改为优先判断`/sys/kernel/btf/vmlinux`文件，以及其他BTF特征的`vmlinux-*`目录等 。
  - 增加运行原理图。

## tls(openssl) 模块
- 支持gnutls 、 nspr 两个类库的数据捕获
- 重命名子命令，由`openssl`改为`tls`

<hr>

# v0.1.3 (2022-03-20)

- 增加运行环境检测
  - 检测linux kernel必须大于4.18 。
  - 检测kernel config中CONFIG_DEBUG_INFO_BTF必须有，且值为y。
- 去除编译生成的文件（./bin/、./assets/、./user/bytecode/）
- 整理go mod依赖文件

<hr>

# v0.1.1 (2022-03-19)

- 模块拆分，启用子命令模式
- 增加全局可选PID参数，针对特定PID进行数据捕获
- 增加hexdump打印模式

## openssl模块
- 支持自定义openssl的so路径。
- 支持hex进制的数据输出

## bash模块
- 支持自定义bash路径参数
- 支持自定义readline.so路径参数
- 支持hex进制的数据输出

<hr>

# v0.1.0 (2022-03-17)

## openssl模块
- 增加openssl的libssl.so的SSL/TLS数据抓包功能。
- 根据wget路径，自动选择libssl.so路径。

## bash模块
- 自动根据ENV查找bash
- 根据bash自动查找`readline.so`，并进行bash命令捕获