# Output pipeline architecture

Status: implemented target architecture.

## Semantic channels and layers

The output path has three layers and two semantic channels:

```text
OperationalLogRecord -----------------------------+-> output terminals/JSON
                                                  +-> stream PROCESS_LOG
core text: packets -> pcapng -> SDK -> TextEvent ---+-> output terminals/JSON
                                                  +-> stream TEXT
native: keylog/pcapng encoder ---------------------+-> native artifact
                                                  +-> terminal NSS lines (keylog mode)
                                                  +-> network native EVENT
pcapng packets/secrets -> subscriber encoder ------+-> stream PCAPNG
```

Classification happens before encoding: runtime logs are `PROCESS_LOG`,
captured data is `EVENT`. Both use the same v2 envelope in JSON and Protobuf.
Native artifacts remain separate files; file `--output` targets receive only
runtime logs in keylog/pcapng mode. Text-source pcapng remains TEXT and does not
publish its optional raw artifacts as native network events.

## Contracts and ownership

`internal/output/writers.ByteSink` is the raw transport contract:

```go
type ByteSink interface {
    io.Writer
    Name() string
    Flush() error
    Close() error
}
```

`OutputWriter` remains an internal compatibility alias. The CLI output set
owns terminal/JSON publishers and the stream server. Handlers borrow them.
`JSONPublisher` writes and flushes one v2 `LogEntry` per line, with ordered,
bounded network I/O and latched errors; it never reconnects within a generation.
Regular JSON files append each line immediately and sync in the background at
100 pending records or 500 ms from the first one. Close syncs any remainder.
`ConsolePublisher` serializes whole records. It prefixes each TEXT event once
and preserves the payload bytes, including CRLF, blank lines and control bytes.
It adds a final newline only when needed to separate the next record.
Operational logs and keylogs still label every physical line and escape control
characters other than newline/tab. Terminal text is a readable representation,
not a framed transport; machine consumers should use JSON or Protobuf.

`WriterFactory` constructs local native files and JSON destinations. Hook
text retains `String()`/`StringHex()` output; SDK text retains formatted decoded
content plus structured metadata. Decoded text headers display `pid` and `pname`
separately; `connection` contains the SDK's original endpoint tuple, transport
and generation, without its legacy PID-FD-name prefix. Unknown process metadata
is shown as `pid=0 pname=""`. The SDK connection ID and typed event UUID remain
unchanged. `KeylogWriter` normalizes each NSS record to
one trailing newline; `KeylogHandler` deduplicates it. `NativeSink` publishes
encoded NSS/pcapng bytes after the encoder, never raw packet rows or summaries.

The dispatcher owns registered handlers. A handler owns its encoder/session
and the primary ByteSink it was constructed with. `pcapng.KeylogAdapter` is a
borrowed DSB view: it may synchronously flush queued keylogs but never closes
the `pcapng.Session` or sink. The session copies packet and keylog bytes before
queueing them; its serving goroutine serializes encoder writes.
`PcapngHandler` stops producers, drains DSBs and packets, flushes the pcapng
encoder and sink, then closes the sink. Close is
idempotent and failures from every layer are joined and returned. A session
that encoded no packet returns a "nothing captured" notice
(`pcapng.IsEmptyCapture`); `PcapngHandler` logs it as a warning instead of
returning it, so an idle capture or a reload before any traffic does not end
the process. A network subscriber's session keeps it so that receiver's file is
not reported as complete.

A local capture session (`NewSession`, and `NewLowLatencySession` behind the
decrypted-text path) bounds the packets it has accepted but not yet handed to
its sink, including the batch held for the DSB grace period or blocked in a
slow sink, to 256 MiB charged as data + argv + 128 bytes per packet. When the
bound is reached the newest packet is dropped without a per-packet error; DSBs
and the section/interface header blocks are never dropped. Drops are counted
(`Session.DroppedPackets`) and logged as one `pcapng packet queue full` warning
per second; the strict E2E log check treats that warning as a failure. Capture
continues, and every accepted packet is still written, but the result is
partial: `Session.Close` logs one `pcapng capture is incomplete` warning with
the total and returns one error wrapping `pcapng.ErrIncompleteCapture` with
the drop count. `PcapngHandler.Close` never
downgrades it as an empty capture, so it reaches the CLI through the probe's
Close and the process exits nonzero; on reload it ends the process like any
other failed generation shutdown. A packet leaves the encoder batch when its
charge is released, so retained packet memory follows the charge even while a
sink blocks in the middle of a batch. A dropped packet leaves a TCP sequence gap: the
decryption SDK does not emit plaintext past the gap for that direction, so
decrypted output for that connection is incomplete, never misaligned. If the
SDK's out-of-order buffer for that direction then exceeds its limit, the SDK
closes the connection and returns the reassembly error when the stream ends,
which the decrypted-text pipeline reports as a failure. Network subscriber
sessions keep their strict 4 MiB `ErrQueueFull` bound instead.

Typed destinations implement `OperationalLogSink` or `CapturedEventSink`.
The internal `stream.Server` implements both contracts and is deliberately
not an `io.Writer` or ByteSink. The zerolog adapter exists only at the
operational-logger edge.
Injected runtime dependencies are borrowed, excluded from configuration JSON,
and reattached after reload. Destinations cannot be changed through HTTP, and
core factories reject old destination/rotation fields, including null/zero.
Network outputs close after final drain at each generation boundary. Native
local files append new NSS lines or independent pcapng sections on reload and
rollback, preserving preceding capture data.

## Mode, text source, and destination matrix

`tls`, `gotls`, and `gnutls` default to the `pcapng` source in text mode. When
`--ifname`/`-i` is omitted for packet capture, the shared
`config.CaptureInterfaceConfig` selects an up, non-loopback Ethernet interface from the main-table IPv4/IPv6 default route with the lowest metric.
Without a usable default route it prefers the largest historical RX+TX byte
counter, then an up interface; ties use the lowest interface index. This is
a startup heuristic, not traffic sampling or policy-routing resolution. A
WARN startup log identifies the interface and reason and tells users how to
override it with `-i`/`--ifname`. Explicit choices (including `lo`) are retained,
and repeated validation keeps the selected interface. No usable candidate
produces an actionable configuration error. Explicit `--text-source=hook` retains
function-hook capture without an interface. All three HTTP configs use the same
mode-dependent default when `text_source` is omitted or empty; keylog/pcapng modes do not inherit it.

| Mode / text source | Terminal | Output file | Network JSON / Protobuf v2 |
| --- | --- | --- | --- |
| text (hook) | labelled formatted text | logs + TEXT | logs + TEXT |
| text (pcapng source) | labelled SDK-decoded text | logs + TEXT | logs + TEXT |
| keylog | logs + labelled NSS records | logs only | logs + encoded NSS bytes |
| pcapng | logs only | logs only | logs + encoded pcapng bytes |

`-m text --text-source=pcapng` uses the same packet and keylog dispatcher records as pcapng, but
passes their pcapng encoding through a pipe to `ecapture_decryptor`. The SDK
reads DSB blocks incrementally, waits for late secrets, reassembles TCP and
HTTP, then emits complete messages or the explicitly selected events. The pcapng session flushes
at a short interval without a fixed DSB grace period. The plaintext sink is
the primary destination; a pcapng copy and standalone keylog are optional.
The SDK callback publishes reconstructed TEXT through the configured typed
publishers, including the subscription service when enabled; the raw packet
publisher is not registered for this text source.

### Decryption termination and diagnostics

The streaming API returning while capture is active is a terminal pipeline event,
including an unexpected nil/EOF return. A returned API cannot consume further
input, even when its error contains old connection failures. `decrypt.Sink`
latches the first cause as `internal/errors.PipelineError`, interrupts both pipe
ends and network output, and calls `BaseProbe.Fail`. The probe's cancellable
context wakes `runProbe` without another packet or keylog event. Dispatch checks
that terminal state before delivery; readers and dispatcher do not log it again.
The CLI logs one safe operational error, cancels the generation, stops the probe,
closes/joins readers and handlers, and exits nonzero. There is no automatic
restart. The full cause remains available through `errors.Is` / `errors.As`;
arbitrary SDK error strings (which can contain captured data) are not logged.
The typed keylog resource-limit sentinel has a specific safe reason.

A pcapng encoder/write/flush failure stops the serving loop at its first error,
rejects new producers, and drops queued data instead of retrying a broken stream.
Packet, DSB and timer failures use the same terminal path for decrypted output.
The session stores one error, rather than repeatedly joining the SDK's historical
connection error list. Cleanup errors are retained in bounded owner-level joins.

Connection diagnostics delivered through `OnDiagnostic` do not signal pipeline
failure. The SDK remains responsible for bounded late-key waiting, record-state
recovery, and isolating an unrecoverable connection or direction. eCapture never
skips an arbitrary TLS record and resumes damaged cipher state. Diagnostics use
one fixed bucket per pipeline (at most one record per five seconds, with a
suppressed count on the next record); there is no per-connection counter map.
Only bounded SDK reason codes are logged, without keys, payloads or connection
identifiers. Ordinary progress diagnostics retain their debug severity.

Normal shutdown drains accepted pcapng data before closing the pipe input; only
an EOF initiated by that close is expected. Cancellation starts a five-second
drain deadline. Expiry cancels the SDK and interrupts pipe and network I/O
without taking the write mutex. A stalled drain is an error, not successful
cleanup. This relies on the SDK joining its workers after input/context
cancellation and typed publishers honoring context. It cannot bound an OS-level
uninterruptible regular-file write/fsync or an arbitrary non-cancellable writer.

After the SDK reads the local pipe EOF, an isolated `ErrConnectionFailures`
summary produces one warning that some connections could not be fully decoded.
Healthy messages still drain. The SDK can join connection history with input
failure, callback failure or cancellation. Check the entire result before
accepting a summary. An unknown sibling error, a keylog resource limit or an
output failure still fails the generation. When updating the SDK, check
`DecryptorEngine.connectionError` and `DecryptPcapngStreamWithOptions` against
`TestSinkRealSDKMixedConnections` and `TestSinkShutdownClassification`.

Each section has one interface description. All packets use index 0, including
packets with argv comments. For explicitly selected TUN (`ARPHRD_NONE`),
cellular (`ARPHRD_RAWIP`) and PPP devices, `pcapng.InterfaceLinkType` selects
`LINKTYPE_RAW` (101). Loopback, unknown devices and lookup failures retain
Ethernet framing. TC uses the same choice for its IP offset and pcap filter
on kernels with global variable support. Older kernels retain the Ethernet
parser and their existing filter limitations.

PID and UID checks apply once TC can match a packet to a send context.
The TCP handshake can precede the first send. If another process is filtered
out after its SYN, the SDK can report `missing_client_hello` for that flow and
include it in the connection summary even when the selected flow decrypted successfully.

TC reports send-context PID/Comm in the event header without modifying wire
packets. `PacketEvent` passes these fields and endpoint provenance to
`Session.WritePacketWithProcess`, which appends a process trailer to the original
frame or raw IP packet. The trailer contains big-endian magic `0xCC0C4CFC`, uint32 PID,
uint8 Comm length, up to 16 Comm bytes, version `1`, endpoint `1` (source) or
`2` (destination), and four zero FCS placeholder bytes. The legacy prefix stays
compatible with `utils/ecapture.lua`; this is packet data, not an EPB option.

Send-context probes also read `current->mm->arg_start/arg_end` through an eBPF
helper, preserving NUL-separated argv bytes up to 256 bytes. Longer argv is
explicitly marked truncated; failed reads stay unknown. No procfs lookup is
performed. Large SKBs omit optional argv to leave room in the perf sample.
`network_map` carries the snapshot alongside PID/Comm. The perf ABI
is a 48-byte header (the original 40-byte prefix plus uint32 argv length and
uint32 truncation flag), then argv bytes and the unchanged packet bytes.
Both file and low-latency sessions write argv in a standard EPB comment:
`eCapture argv v1 <0|1> <base64>`, where the flag denotes truncation. The legacy
PID/Comm trailer is unchanged, so SDK v1.4.1 and older Lua readers retain their
existing behavior; the updated Lua plugin displays quoted argv and truncation.
Arguments are captured data and must not be copied into operational logs.

Decryptor v1.4.2 and later read these EPB comments into optional `ProcessArgs` snapshots.
The reconstructed publisher forwards raw argv and its truncation flag through
v2 `TextEvent.process_args` and `process_args_truncated` (fields 18/19)
without altering the formatted TEXT payload or connection identity. These fields
are nested under `LogEntry.event_payload.text`; v1 decoders are not supported.
Consumers must preserve the raw bytes and truncation flag; process arguments
are captured snapshots, not guaranteed original exec commands.

Decryptor v1.4.7 and later read legacy and extended process trailers on both
Ethernet frames and raw IPv4/IPv6 packets. Minimum frame padding applies only
to Ethernet. Raw IP trailers start immediately after the outer IP packet.
Ownership is independent of connection keys. One known local endpoint owns both
directions. Two local endpoints use their respective senders. Missing or
conflicting ownership stays unknown. Late observations only affect subsequent
callbacks. TC attribution does not resolve VLAN/IPv6 extension headers,
namespace collisions, shared sockets or missed TCP SYN reuse. Keep the SDK
pinned to a version that reads both link types and retain the gopacket
replacement.

When the SDK provides `Metadata["tls"]` as a string map, the text/pcapng
publisher copies this non-secret handshake snapshot into v2 `TextEvent.tls`
(field 20), nested under `LogEntry.event_payload.text`. This does not change the
formatted TEXT payload. Version/cipher/ALPN are observed selections, while
JA3/JA4 and SNI come from the first wire ClientHello (Outer for ECH). Missing observations
remain absent. SDK v1.4.3 introduced this optional metadata. Since v1.4.5,
the SDK waits for missing TCP bytes before acting on an early FIN.

`config.DecryptConfig` holds the shared serializable parsing options for TLS,
GoTLS and GnuTLS. `--text-protocol` selects DoT/DoH/DoQ/MQTT/Redis;
`--text-http-events` selects incremental HTTP/SSE/H2 gRPC and permits the
optional `--text-max-decoded-body` gzip expansion bound. `--text-tls-upgrade`
selects one explicit STARTTLS/CONNECT negotiation. `--text-udp-protocol=dtls`
selects the SDK's limited DTLS 1.2 record decoder; UDP otherwise remains QUIC.
All require text/pcapng source. SDK option validation runs before opening sinks.

`--text-raw` selects authenticated TLS bytes, QUIC STREAM chunks and DATAGRAM
messages without application parsing. Tagged events and nested TLS output
preserve all SDK metadata as JSON and payload as lossless hex, including empty
headers/trailers/datagrams. Only actual stream metadata adds offset/end/stream
fields. Terminal events and v2 TEXT payloads use the same formatted
representation; its header records the decoded byte length. Untagged complete HTTP messages keep
their existing text representation.
For structured events, typed `OriginalLength` is the length of that text representation. A TLS end
marker denotes the end of captured input, not a complete application message;
QUIC end denotes STREAM FIN. Early-data acceptance and `tls_depth` must not be
dropped or treated as a single application stream. ECH still lacks probe-side
ECH_SECRET/ECH_CONFIG capture; do not infer live support from SDK tests alone.
DTLS master-secret events use version 0xFEFD and the TLS 1.2 CLIENT_RANDOM
keylog representation. Application routing remains explicit. Normal key-update,
HRR and early-data acceptance/rejection progress is logged at debug level;
failure diagnostics remain warnings, subject to the bounded diagnostic bucket
described above. Observers write safe reason codes to the operational logger.

The maintained strict Linux E2E suites exercise TLS/OpenSSL, GoTLS and GnuTLS
using stdout/stderr, JSON files, outgoing TCP and v2 subscriptions. Tests retain
plaintext/metadata assertions, independent keylog and DSB decryption, native
file isolation, and removal/reload validation.

## CLI normalization

`--output` accepts repeated stdout/stderr, file paths/file://, and outgoing
TCP destinations. Outgoing WS/WSS is unsupported. No explicit output
means stdout; explicit values replace that default. Duplicate targets and
file aliases shared with native artifacts are rejected before opening sinks.
Terminal streams cannot be native artifact destinations.

`--model keylog` requires `--keylogfile`; `--model pcapng` requires `--pcapfile`.
Text-source pcapng may additionally save either artifact. Native files are
created with 0600 permissions, truncated on first capture startup, and appended
on reload/rollback. JSON files append with 0600 permissions. Existing file
permissions are retained. Rotation CLI flags and old output/listener names
are removed, with no compatibility routing.

### FIFO destinations

Pre-create a FIFO with `mkfifo -m 600 PATH` and open its reader before starting
capture. `--output PATH` retains v2 JSON Lines (including operational logs);
`--keylogfile PATH` and `--pcapfile PATH` retain raw NSS and pcapng bytes. A FIFO
cannot alias another destination. Other special files remain unsupported.

The shared file writer opens nonblocking, fails immediately without a reader,
and bounds each FIFO write/flush to five seconds. FIFO flush drains user-space
buffers without fsync; regular-file durability is unchanged. The first FIFO
write failure is retained through close, with no reconnect or partial retry.
Native artifact handles close on reload; keep a read end open across the EOF
boundary so the next generation can open its writer and emit a fresh pcapng
section. JSON FIFO handles, like JSON
files, remain open across reload. FIFO does not change pcapng batching or the
DSB grace period and does not provide historical replay.

## Streaming protocol

`--stream-listen ws://host:port/path` exposes only the selected WebSocket path.
Clients must negotiate `ecapture.v2`. Each binary frame is a v2 `LogEntry`:
`HEARTBEAT`, `PROCESS_LOG` or `EVENT`. Event contains a capture-format enum and
matching oneof: TextEvent metadata/payload, KeylogEvent.data, or PcapngEvent.data.
See `protobuf/proto/v2/ecaptureq.proto` and `protobuf/v2` for schema/validation.

A receiver concatenates native bytes in arrival order within one connection.
Message boundaries need not coincide with pcapng block/packet boundaries.
Every 25 ms, a native pcapng subscription sorts new packets with the previous
batch and emits packets through that batch's latest timestamp. The remaining
packets count toward the subscription limit until the next tick, flush or close.
Later arrivals can still be out of order. Local files and the SDK batch separately.
Each late pcapng subscriber gets an independent encoder starting with SHB/IDB,
then future packets and secrets. Historical traffic/secrets are not replayed;
old TLS sessions may not decrypt, and subscriber files differ from local files.
A new client gets the current collector-info snapshot and at most 128 recent
operational logs, never historical events. `collector_info` is a bounded JSON
`PROCESS_LOG` retained separately from log rotation; see `protobuf/PROTOCOLS.md`.

Normal generation shutdown drains encoders/queues and closes WS with code 1000;
failed capture uses 1011. TCP EOF does not prove completeness. Receiver examples
preserve incomplete/abrupt files as partial and start a fresh artifact on a new
connection. A slow subscriber is disconnected; queue/client counts and network
waits are bounded. Server close joins its goroutines and is idempotent.

## Verification contract

Changes must preserve content and failure behavior, not merely create output:

- Unit and race coverage checks short writes, flush/close errors, concurrent
  producers, repeated close, pcapng packet/DSB drain, and queue saturation.
- Runtime dependencies stay out of configuration JSON and remain borrowed
  across reload; repeated validation and removed-flag rejection are tested.
- Strict core TLS E2E checks all supported destinations, independent keylog/DSB
  decryption, operational/event isolation, typed Protobuf v2 classification
  alongside JSON/terminal output, and final delivery during graceful shutdown.

Use [build and verification](build-test.md) for commands and platform gates,
and the [E2E guide](../../test/e2e/README.md) for the maintained matrix. Retain
the performance checks in [performance benchmarks](../performance-benchmarks.md)
when changing hot-path decode, dispatch, or output work.
