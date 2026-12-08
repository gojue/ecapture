# eCapture architecture guide for coding agents

Read this guide when changing runtime flow, probe ownership, event dispatch,
output behavior, or package boundaries. Repository-wide rules in
`../../AGENTS.md` take precedence.

## Runtime flow

```text
main.go
  -> cli.Start()
  -> cli/cmd.Execute()
  -> Cobra subcommand RunE
  -> module config + runProbe(probeType, config)
  -> config.Validate()
  -> factory.CreateProbe()
  -> Probe.Initialize() / Start()
  -> assets.Asset("bytecode/...") + ebpfmanager
  -> eBPF perf/ring-buffer sample
  -> EventDecoder.Decode()
  -> optional EventPreprocessor for module-private records
  -> events.Dispatcher.Dispatch()
  -> text publisher or low-latency pcapng -> decrypt SDK -> TEXT publisher
  -> keylog / pcapng encoder -> local native ByteSink + native EVENT publisher
  -> process-lifetime terminals / JSON outputs / optional v2 subscriptions
```

`runProbe` also owns signal handling and runtime configuration reload. Probe
packages are imported by the CLI, which triggers each `register.go` `init()`
and installs a constructor in the global factory.

Deleting a seemingly unused probe import can therefore make
`factory.CreateProbe()` fail at runtime. Registration currently discards
duplicate-registration errors. The factory map has no runtime synchronization;
keep registration in package initialization and do not modify it after
concurrent probe use begins.

## CLI and probe matrix

| CLI | Go package | Main eBPF source | Notes |
| --- | --- | --- | --- |
| `tls` | `internal/probe/openssl` | `kern/openssl*_kern.c`, `kern/boringssl*_kern.c` | OpenSSL/BoringSSL; text (hook or pcapng source), keylog, pcapng |
| `gotls` | `internal/probe/gotls` | `kern/gotls_kern.c` | Go symbol/ABI discovery; text (hook or pcapng source), keylog, pcapng |
| `gnutls` | `internal/probe/gnutls` | `kern/gnutls_*_kern.c` | Versioned offsets; text (hook or pcapng source), keylog, pcapng |
| `nspr` (`nss` alias) | `internal/probe/nspr` | `kern/nspr_kern.c` | NSS/NSPR |
| `bash` | `internal/probe/bash` | `kern/bash_kern.c` | Shell command auditing |
| `zsh` | `internal/probe/zsh` | `kern/zsh_kern.c` | Non-Android |
| `mysqld` | `internal/probe/mysql` | `kern/mysqld_kern.c` | MySQL/MariaDB queries; non-Android |
| `postgres` | `internal/probe/postgres` | `kern/postgres_kern.c` | PostgreSQL queries; non-Android |

With `ANDROID=1`, `variables.mk` keeps BoringSSL/OpenSSL, GoTLS, and Bash
targets and excludes zsh, GnuTLS, NSPR, MySQL, and PostgreSQL.

## Repository map

- `main.go`, `cli/main.go`: thin process entry points.
- `cli/cmd/`: Cobra commands, global flags, module config wiring, lifecycle,
  environment checks, and upgrade/reload orchestration.
- `cli/http/`: runtime configuration HTTP API and platform-specific config
  factories.
- `internal/domain/`: central interfaces for configuration, probes, events,
  decoders, handlers, and dispatch.
- `internal/config/`: `BaseConfig` shared by probe configurations.
- `internal/factory/`: global probe constructor registry.
- `internal/probe/base/`: shared logger, writer, dispatcher, readers, optional
  reorder, and shutdown behavior.
- `internal/probe/<name>/`: one module's config, events/decoders, manager
  setup, attachments, map registration, and lifecycle.
- `internal/events/`: validated synchronous fan-out to registered handlers.
- `internal/output/`: shared v2 records, terminal/JSON/native publishers,
  borrowed runtime output dependencies and the zerolog operational-log adapter.
- `internal/output/writers/`: native file and JSON transport ByteSinks,
  including file/TCP writers and keylog encoding. The reusable WebSocket writer
  is not a supported CLI output destination.
- `internal/output/pcapng/`: the serialized pcapng representation session and
  its borrowed keylog adapter.
- `internal/output/decrypt/`: in-process pcapng pipe to the independent
  decryptor SDK and reconstructed message/raw chunk output routing.
- `internal/output/encoders/`: standalone abstractions not currently wired
  into the production probe path.
- `kern/`: eBPF C sources and shared headers. `kern/bpf/<arch>/` contains the
  tracked x86/arm64 headers; LoongArch `vmlinux.h` is generated from a recorded
  Linux 6.6+ BTF source and remains ignored.
- `variables.mk`: targets, architectures, build tags, output names, tools.
  `functions.mk`: version checks and the Go link command.
- `.build/<target>-<goarch>/bytecode/`: generated core and non-core BPF
  objects. The root `bytecode/` path is a legacy generated location.
- `assets/ebpf_probe_<target>_<goarch>_bindata.go`: ignored, architecture-tagged
  go-bindata output.
  `assets/ebpf_probe_stub.go` only supports builds without real assets.
- `internal/output/stream/`: internal Protobuf v2 WebSocket subscription
  service (`package stream`), separate from the eCaptureQ client product.
- `pkg/event_processor/`: standalone HTTP/1.x and HTTP/2 reconstruction with
  its own event contracts; not imported by the production CLI path.
- `protobuf/proto/`, `protobuf/gen/`: protocol sources and generated Go.
- `test/e2e/`: maintained Linux/Android harnesses plus older compatibility
  scripts.
- `builder/`: release, image, and package build machinery.

## Central contracts

### Configuration and probes

`domain.Configuration` supplies module validation and shared config access.
Validation can occur in the CLI and again during probe initialization, so it
must remain idempotent and avoid irreversible side effects.

`domain.Probe` defines `Initialize`, `Start`, `Stop`, and `Close`. Concrete
probes normally embed `*base.BaseProbe`:

- BaseProbe borrows the process operational logger, owns dispatcher/sink setup, the default text
  handler, readers, optional perf reorder, and shared shutdown.
- Concrete probes own the eBPF manager, attachments, maps/decoders,
  mode-specific handlers, version selection, and module resources.

### Events and decoders

`domain.Event` is the user-space representation of an emitted binary record.
Implementations provide decode/validate, text and hex rendering, clone, type,
and UUID behavior. Clone semantics are historically uneven; do not assume all
existing implementations make a populated deep copy. The dispatcher calls
`Event.Validate()` even when a decoder already validated the record, so event
validation must be idempotent and free of destructive side effects.

`domain.EventDecoder` instances are associated with maps by name or pointer.
An optional `domain.EventPreprocessor` consumes decoded module-private
records before output dispatch. OpenSSL uses this for connection metadata: its
connection decoder updates a PID/FD cache, and its TLS data decoder enriches
output events from that cache. Connection records never reach output handlers.
`domain.MonoNsEvent` makes an event eligible for perf reorder and must preserve
the BPF monotonic timestamp. Reorder also requires `GetPerfReorder()` to be
enabled and the decoder's prototype event to implement that interface.
See [perf event reorder](probe-development.md#perf-event-reorder) for the
configuration, timestamp sources, and reader shutdown contract.

## Lifecycle and concurrency

Typical concrete lifecycle:

1. Validate the concrete config and call `BaseProbe.Initialize()`.
2. Call `BaseProbe.Start()`.
3. Select and load the embedded BPF object.
4. Initialize and start the eBPF manager.
5. Resolve event maps and associate their decoders.
6. Start tracked perf/ring-buffer readers.
7. During shutdown, `runProbe` cancels its context, calls `Stop`, then calls
   the concrete `Close` implementation.

`BaseProbe.Fail` latches a terminal output error and cancels its child context.
The CLI observes `RuntimeDone` even without events and owns Stop/Close; worker
goroutines never close the dispatcher themselves. `RuntimeError` is independent
of ordinary parent cancellation, so a shutdown race cannot erase a failure.
Base close is idempotent and joins tracked readers before closing handlers.

`BaseProbe.Stop()` currently changes only `isRunning`; it does not close a
reader. Concrete `Close` implementations normally stop the eBPF manager and
module-specific resources before calling `BaseProbe.Close()`. Base close then
closes its tracked readers, waits for reader loops, and finally asks the
dispatcher to close every registered handler exactly once.

All partial-start cleanup and repeated `Close` paths must be safe. Custom
readers must use both `TrackReader()` and `GoReaderLoop()` or equivalent
tracking so Base close does not race with dispatch.

The dispatcher has important semantics:

- It validates then fans an event out synchronously.
- It invokes only handlers whose explicit `Supports(Event)` returns true.
- Handler map iteration order is undefined.
- Slow handlers block the reader that called dispatch.
- Multiple map readers can enter the same handler concurrently.
- Perf reorder is local to one map/reader, never a global order across maps.
- Byte-backed handler registration uses handler and sink names; typed
  publisher handlers have a nil `Writer()` and a self-contained unique name.
- Dispatch aggregates every supported-handler failure. Successful fan-out
  cannot hide another destination failure, and no supporting handler is an
  explicit error.

Handlers and sinks are concurrency-safe and idempotently closeable. The
dispatcher is the sole handler close owner; typed publishers are borrowed
process-lifetime dependencies.

## Output semantics

- `--output`: repeatable process-lifetime destinations, default `stdout`.
  stdout/stderr label readable lines; files and outgoing TCP use v2 JSON Lines.
- `--config-listen`: optional HTTP configuration update listener.
- `--stream-listen`: optional binary Protobuf v2 WebSocket listener; clients
  must negotiate `ecapture.v2` and capture never waits for a client.
- `--keylogfile`/`--pcapfile`: required local native artifact for the respective
  mode; optional artifacts in reconstructed text mode. Native modes send only
  runtime logs to output files, while network outputs carry encoded native bytes.
- The old listen/eventaddr/logaddr/ecaptureq flags are removed without aliases.

A valid pcapng result contains packet blocks and an embedded TLS Decryption
Secrets Block, not merely a non-empty file. CLI and BaseProbe lifecycle records
use the same operational logger graph. See `output-pipeline.md` for contracts,
ownership, the destination matrix, and subscription service semantics.

## Asset and platform model

```text
kern/<target>_kern.c
  +-> .build/<platform>-<goarch>/bytecode/<target>_kern_core.o ----+
  +-> .build/<platform>-<goarch>/bytecode/<target>_kern_noncore.o -+
       -> assets/ebpf_probe_<platform>_<goarch>_bindata.go
       -> .build/<platform>-<goarch>/bin/ecapture
       -> bin/ecapture (E2E/direct-invocation compatibility copy)
```

Asset keys, `variables.mk:TARGETS`, and Go selectors must agree exactly. The
real asset file uses the `ebpfassets` tag; the stub lets clean-checkout code
compile but `Asset()` cannot start a probe. The `dynamic` tag selects the real
elibpcap integration.

`make all`, `make core`, and `make nocore` link the embedded asset mode as
`all`, `core`, and `noncore`, respectively. `base.BaseProbe` resolves the
shared bytecode selector during initialization: auto mode uses the cached
kernel BTF result subject to the linked asset set, and selection verifies the
exact go-bindata key before a probe attempts to load it.

- Linux production tags: `linux,netgo,ebpfassets,dynamic`.
- Android production tags: `ecap_android,netgo,ebpfassets,dynamic`.
- Linux runtime architectures are amd64, arm64, and loong64. Loong64 requires
  kernel 6.6+ and its generated asset is constrained by the `loong64` build
  tag; Android remains amd64/arm64 only.
- Android intentionally uses Linux system semantics plus `ecap_android`, not
  an ad-hoc `GOOS=android` workflow.
- Most platform splits use `ecap_android`/`!ecap_android`; inspect nearby
  helpers because some low-level files also use standard `android` tags.

## Current implementation boundaries

- OpenSSL >= 3.2 QUIC objects (`ssl_st.type` other than
  `SSL_TYPE_SSL_CONNECTION`) are recognized by `openssl_ssl_type` in
  `kern/openssl.h`, which reads the `SSL_ST_TYPE` offset that only 3.2+
  assets define, and `openssl_resolve_tls_connection` maps them to the inner
  `SSL_CONNECTION` that holds the TLS state: `qc->tls` for a QUIC connection
  (`QUIC_CONN_ST_TLS`) and `xso->conn->tls` for a QUIC stream
  (`QUIC_XSO_ST_CONN`; both offsets are emitted by the 3.2/3.5 generators in
  `utils/`). The 3.2+ master-key probe reads client random and secrets from
  that inner connection, so the native OpenSSL QUIC stack produces keylog
  lines too; the text-mode `SSL_read`/`SSL_write` probes capture the stream
  plaintext, take `version` from the inner connection and report `fd` as
  zero (the QUIC network BIO is not covered by the offsets). Objects of
  unknown type, or unreadable pointers on the way, are skipped instead of
  being read with `SSL_CONNECTION_ST_*` offsets. Pre-3.2 assets compile all
  of this out. `TestOpenSSLQuicObjectGuard` in `test/kern` pins the
  contract.

- GnuTLS version selection is patch-specific because its master-secret offsets
  vary across releases. Keep `gnuTLSVersionAssets`, the matching C sources,
  and `variables.mk:TARGETS` synchronized.
- Runtime reload uses a fresh probe context and reattaches borrowed runtime
  output dependencies, but keeps the originally selected factory probe type.
  HTTP success is sent only after the candidate generation starts; a failed
  start restores the previous same-probe configuration when possible.
- Shared serializable probe fields use `internal/config.CommonConfig` across
  Cobra commands and HTTP config factories. Core HTTP factories reject removed
  destination/rotation fields, including explicit empty/zero values. Startup
  output destinations are borrowed runtime dependencies and cannot be replaced
  through HTTP.
- Event rotation CLI options are removed. Truncate size still has no current
  production consumer.
- Bytecode selection is process-stable: `--btf=0` uses cached kernel BTF
  detection, `1` requires CO-RE, and `2` requires non-CO-RE. Explicit requests
  fail rather than switching when the current binary lacks that asset mode.
- `pkg/event_processor` and `internal/output/encoders` are not in the live
  production event path. `pkg/event_processor` has a separate event interface
  and EventType ordering, so reconnecting it requires an explicit adapter.

For changes to any of these areas, also read
`probe-development.md` and `build-test.md` in this directory.
