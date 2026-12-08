# eCapture probe development guide for coding agents

Read this guide before adding or changing a probe, eBPF event, attachment,
decoder, capture mode, CLI configuration, OpenSSL mapping, or generated
protocol. Repository-wide rules in `../../AGENTS.md` take precedence. Use
`architecture.md` for runtime ownership and `build-test.md` for verification.

## Start from the nearest working design

Before editing, identify:

- the closest probe with the same attachment type: uprobe/uretprobe, kprobe,
  TC, symbol offset, or Go ABI discovery;
- its supported platforms and build tags;
- perf buffer versus ring buffer behavior;
- output modes and handlers it installs;
- CO-RE and non-CO-RE asset selectors;
- required PID, UID, cgroup, library, or version filters.

Probe implementations are historically uneven. Copy the smallest matching
pattern, then verify every contract below instead of assuming another module
is fully correct.

## Add a probe

1. Add a `factory.ProbeType` and keep string/config mappings synchronized.
2. Create `internal/probe/<name>/config.go`; embed `*config.BaseConfig`, add
   module fields, and implement idempotent validation.
3. Add event structs and decoders. Implement decoding, validation, `String`,
   `StringHex`, `Clone`, `Type`, and `UUID` as required by `domain.Event`.
4. Implement the concrete probe around `*base.BaseProbe`, including manager
   setup, attachments, map/decoder associations, readers, and cleanup.
5. Add `register.go` and register the constructor from `init()`.
6. Import the package from the relevant CLI platform file so registration
   actually runs.
7. Add a Cobra command in `cli/cmd/`, bind module-specific flags, route shared
   fields through `runConfiguredProbe`, and pass the correct factory type.
8. Update `cli/http/` config factories if runtime configuration supports the
   module.
9. Add `kern/<name>_kern.c` or reuse an intentional shared object. Add an
   independent base target to `variables.mk:TARGETS` when it produces assets.
10. Add `ecap_android`/`!ecap_android` guards and target filtering where
    appropriate.
11. Add config, decoder, malformed-input, lifecycle, and mapping unit tests,
    then the smallest strict Linux/Android E2E case.

Keep factory registration in package initialization. The constructor map is
not designed for mutation after concurrent runtime use begins.

## Attachment, map, and constant contract

Treat these pairs as one atomic change:

| Kernel/user target | Go manager or decoder |
| --- | --- |
| C `SEC("...")` | `manager.Probe.Section` |
| C BPF function name | `EbpfFuncName` |
| target symbol or offset | `AttachToFuncName` or `UAddress` |
| target library/binary | `BinaryPath` |
| C map identifier | `manager.Map.Name` and decoder association |
| C global variable | `manager.ConstantEditor` |
| C event record | Go event and `DecodeFromBytes()` |

Changing only one side often compiles but emits no user-space events. A map is
not live until the manager defines it, the correct decoder is registered, and
a tracked reader is started.

When editing filters or constants such as `target_pid`, `target_uid`, or
`less52`, preserve paths for kernels that cannot rewrite `.rodata` globals.

## Kernel/user event ABI

C event structs and Go decoding code form a binary ABI. Update them together.

- Preserve field order, signedness, fixed widths, byte order, arrays, unions,
  and explicit or implicit padding.
- Use fixed-width C/Go fields for data crossing the map boundary.
- Check all lengths and discriminator values before slicing or copying.
- Accept valid trailing perf-sample alignment padding. Select an event variant
  using a safe minimum size plus validated content, not exact length alone.
- Update validation, clone/string methods, UUID/type behavior, and any handler
  interface assertions with the struct.
- Keep `Event.Validate()` idempotent and non-destructive; decoders may validate
  before the dispatcher validates the same event again.
- For reordered events, retain the BPF monotonic timestamp and implement
  `domain.MonoNsEvent` consistently.
- Add byte-level tests for zero, short, malformed, maximum, and padded inputs.

Useful comparisons include `kern/openssl.h` with
`internal/probe/openssl/event.go`, and `kern/gotls_kern.c` with the GoTLS event
decoder.

## Lifecycle checklist

### Initialize

- Assert/validate the concrete configuration.
- Keep `Validate()` idempotent because the CLI may already have called it.
- Call `BaseProbe.Initialize()` to create common logging, output, dispatcher,
  and default handler state.
- Do not leave resources behind when later initialization fails.

### Start

1. Call `BaseProbe.Start()`.
2. Pass the probe/version-specific base asset name to
   `BaseProbe.SelectBytecode`; the shared selector applies the stable BTF and
   linked asset mode.
3. Load bytes from the exact go-bindata key.
4. Build probes, maps, constant editors, and manager options.
5. Initialize and start the manager.
6. Resolve maps and associate decoders.
7. Add any mode-specific handlers.
8. Start every tracked reader.

Do not suppress load, attach, map-lookup, or reader-start failures. Runtime
readers currently warn and continue after a lost sample, while strict E2E
treats any lost-sample evidence as a test failure; preserve that distinction.

### Readers and dispatch

- Use BaseProbe's perf/ring-buffer helpers when possible.
- Module-private records can be consumed by a decoder's optional
  `domain.EventPreprocessor` before generic output dispatch. Keep that
  preprocessing concurrency-safe when maps have separate reader loops.
- A custom reader must be registered with `TrackReader()` and execute through
  `GoReaderLoop()` or equivalent tracked ownership.
- Dispatcher fan-out is synchronous and unordered; it does not route on
  `Event.Type()`. Only handlers whose `Supports(event)` returns true run.
- Multiple readers can invoke one handler concurrently. Writers and handlers
  need synchronization and must not depend on handler order.
- A byte-backed handler is registered under
  `handler.Name() + "-" + handler.Writer().Name()`. A typed publisher handler
  may have a nil writer and must supply a unique `handler.Name()` instead.
- Dispatch joins every supported-handler error, even when another handler
  succeeds. An event with no supporting handler is also an error.
- Heavy work in a synchronous handler can increase sample loss. Add bounded,
  explicit async behavior only when ordering and shutdown are defined.

### Perf event reorder

Per-CPU perf buffers can deliver samples out of timestamp order.
`BaseProbe.StartPerfEventReader` can reorder them within a lag window before
dispatch. `BaseConfig.PerfReorder` (`perf_reorder`) enables this behavior;
`PerfReorderLagMs` (`perf_reorder_lag_ms`) selects the window, with zero using
the default 10 ms.

To reorder an event, both the decoder's `GetDecoder(map)` prototype and the
emitted event must implement `domain.MonoNsEvent`. `PerfMonoNs()` must return
the original `bpf_ktime_get_ns()` timestamp, never a wall-clock conversion.
GoTLS preserves this value in `GoTLSDataEvent.BpfMonoNs`; OpenSSL, GnuTLS,
MySQL, and PostgreSQL return their raw `Timestamp`. A decoder without a
qualifying prototype falls back to the ordinary reader and logs that reorder
was ignored.

Reorder is per reader/map, not a global timeline across maps. The bounded
queue flushes under pressure and drains on reader exit; shutdown must join
that final dispatch before closing handlers. Cover ordering, unsupported
decoders, and shutdown drain when changing this path.

### Stop and close

- `BaseProbe.Stop()` currently changes `isRunning` only; it does not close a
  reader.
- Normal successful concrete close paths stop the eBPF manager and
  module-specific closers, then call `BaseProbe.Close()`.
- Base close closes tracked readers, joins their goroutines, then closes the
  dispatcher, joining reader and dispatcher errors.
- Release resources safely after full and partial starts. Change this ordering
  only as an explicit lifecycle refactor with concurrency tests.
- Make repeated close safe. The dispatcher owns registered handlers; a
  handler owns its primary sink/session, while typed publishers and the
  pcapng keylog adapter are borrowed. See `output-pipeline.md` for ownership.

PostgreSQL currently returns early when manager stop fails and can skip Base
close. Treat that as an existing cleanup defect, not a pattern to copy.

## Add OpenSSL or BoringSSL version support

OpenSSL secret hooks can run before ClientHello or after `SSL_clear()`, even
when a session remains attached. The shared master-key probes reject snapshots
with an uninitialized client random before emission. Keep the Go decoder's
zero-random rejection and the DTLS reset E2E regression strict.

OpenSSL patch releases do not each have a unique C file. The authoritative
mapping is `sslVersionBpfMap` in `internal/probe/openssl/libs.go`, which maps
version ranges to representative ABI/offset-specific objects.

1. Confirm target OpenSSL/BoringSSL identification and the supported range.
2. Verify relevant `SSL`, `SSL_CTX`, `BIO`, and secret offsets against the
   closest supported ABI.
3. Reuse an existing object when layouts and hooks are identical. Add a new
   `kern/openssl_<version>_kern.c` or BoringSSL source only when necessary.
4. If independently compiled, add its base name to `variables.mk:TARGETS`.
5. Extend `sslVersionBpfMap` and any supported-range constants.
6. Add detection/mapping tests and padded-event regressions.
7. Clean-build core and non-core assets and validate against the real library
   on Linux/Android as appropriate.

Scripts under `utils/` can download and inspect upstream source or generate
offset wrappers. Read them before use; they are not routine formatting or
validation commands.

## Monitor / auto-discovery

`ecapture monitor` attaches keylog uprobes to every process that uses a
supported TLS stack instead of one named library or binary. It reuses the
standalone assets and decoders and only adds the exec watcher
`kern/monitor_kern.c`. It does not declare `manager.Probe` attachments; each
stack is an engine with this lifecycle:

- detect: `classifyWith` picks stacks from `/proc/<pid>/maps` (`libssl.so`
  for OpenSSL/BoringSSL) and from the executable ELF (`.gopclntab` for Go).
  `sourceFor` picks the mapped file per stack and `detectorFor` resolves its
  asset, version and hooks through the exported module helpers
  (`openssl.DetectKeylogLibrary`, `gotls.DetectKeylogAddr`). The OpenSSL
  hooks mirror `setupManagerKeyLog` (`opensslHooks`); keep them in sync;
- load: `loadedEngine.load` selects one asset per `(stack, asset)` through
  `SelectBytecode`, loads the whole collection with the shared constant
  editors, resolves the master-secret map and the module decoder
  (`openssl.NewKeylogDecoder`, `gotls.NewKeylogDecoder`) and starts one perf
  reader with `StartPerfEventReaderWithSize(--engine-mapsize)`;
- attach: `loadedEngine.attach` opens the target with `link.OpenExecutable`
  and adds `Uprobe`/`Uretprobe` links to the already loaded programs. A
  target without identity is rejected; a target for which no hook produced a
  link is not marked, so a later discovery retries it;
- purge and close: with `--rescan-interval > 0`, attachments that no live
  process mapped for two consecutive rescans are closed; `Close` joins the
  discovery goroutine, then closes every link and engine before
  `BaseProbe.Close`.

File identity rules:

- Targets are identified by `fileID{Dev, Ino}` from `/proc/<pid>/maps`
  (`file_inode(vma->vm_file)`), the inode the uprobe attaches to. On
  overlayfs it is the real layer inode, shared by every container using the
  same image layer. Never compare it with `stat()`'s `st_dev`, and never key
  attachments or caches by path or pid: btrfs subvolumes and overlayfs report
  a different `st_dev` for the same file.
- `resolveTargetPath` attaches through the host path only when two `stat()`
  results (host path and `/proc/<pid>/root` + path) are the same file;
  otherwise it attaches through the process root. Mappings marked
  ` (deleted)` are skipped.
- `detectCache` (by stack and identity) and `classifyCache` (by executable
  identity) are bounded at 4096 entries; errors expire after 60 s,
  negatives after 10 min, positives last until their attachment is purged.

The exec tracepoint fires before `ld.so` maps the shared libraries, so a live
process with no classified stack is retried after 100 ms, 500 ms and 2 s (at
most 4096 pending retries). Libraries loaded later with `dlopen()`, and exec
events lost to a full perf ring (logged with `lost_samples`), are only
recovered by `--rescan-interval`. The exec watcher reports the pid from the
initial PID namespace, so the monitor must read the host's `/proc`.

The monitor is excluded from Android builds (`cli/cmd/monitor.go` is
`!ecap_android` and `kern/monitor` is in the non-Android target list); its
procfs and exec-tracking assumptions have not been validated there.

## Change a CLI or configuration field

Trace the full path:

```text
Cobra flag/binding
  -> module config
  -> shared CommonConfig application in runConfiguredProbe
  -> Validate()
  -> manager constants/attachments or handler setup
  -> cli/http runtime config factory
  -> help/API documentation
  -> unit and E2E tests
```

Adding a field only to `BaseConfig` is insufficient. Add it to the shared
`CommonConfig`/HTTP patch application path, then confirm Android/non-Android
command files and every HTTP factory. Preserve the distinction between
process-lifetime destinations (`--output`, `--stream-listen`, `--config-listen`)
and serialized probe/capture settings. Core HTTP factories reject removed
output/rotation fields as well as process-lifetime destination changes.

Reload uses a fresh generation context and acknowledges HTTP success only
after the candidate starts. It retains the original factory probe type;
failed candidates restore the previous configuration. Network connections end
at generation boundaries; native files append new sections during reload or
rollback, with fresh encoder/deduplication state.

## Change a capture mode or output

Update all affected layers:

- config validation and CLI flags;
- manager programs/maps/constants selected for that mode;
- map-to-decoder associations and reader startup;
- handler installation and supported event interfaces;
- writer creation, concurrency, close, and error propagation;
- output-specific tests and strict E2E assertions.

For TLS modes, keylog output must contain usable secrets. Pcap mode combines a
packet `PcapngHandler` with a `KeylogHandler`/`pcapng.KeylogAdapter` sharing a
`pcapng.Session`. The resulting pcapng must contain packet blocks and an
embedded TLS Decryption Secrets Block that decrypts without an external keylog
preference.

All three TLS packet managers must attach `tcp_sendmsg`, `udp_sendmsg`,
`udp_send_skb` and `udp_v6_send_skb` for TC capture; verify actual attachments
with `bpftool perf show` and inspect `network_map`. `skb_data_event_t` is a
40-byte little-endian header: timestamp, PID, 16-byte Comm, packet length,
interface index, endpoint (0 unknown, 1 source, 2 destination). All three Go
decoders must match; exclude perf padding from packet bytes and rebuild both
asset variants with ABI changes. File trailer format is in `output-pipeline.md`.

## Generated protocols and code

- Edit `protobuf/proto/v2/ecaptureq.proto`, regenerate using the documented
  tool versions in `protobuf/README.md`, and commit matching
  `protobuf/gen/v2/` output. Never edit generated `*.pb.go` manually.
- Regenerate `cli/http/status_string.go` from `cli/http/resp.go` with the
  documented `go generate`/stringer flow.
- Real eBPF assets come from `kern/` through the architecture-isolated
  `.build/<target>-<goarch>/bytecode/` tree; never patch embedded object bytes
  or `assets/ebpf_probe_<target>_<goarch>_bindata.go` directly.
- Keep every probe on `BaseProbe.SelectBytecode`; do not add local
  `GetBTF()==1` suffix logic. Non-CO-RE keys always end in `_noncore.o`.

## No-event troubleshooting order

When a command starts but captures nothing, check in this order:

1. selected core/non-core, architecture, Android, and library-version asset;
2. target binary/library path and PID/UID/cgroup filters;
3. target symbol, offset, section, and BPF function name;
4. manager probe/map definitions and constant editors;
5. map lookup and correct decoder registration;
6. tracked reader startup and reader-loop errors;
7. decoder size/discriminator validation and trailing padding handling;
8. lost samples, handler blocking, and output writer errors.

Do not weaken validation or silently ignore one of these failures to make a
test pass. Follow `build-test.md` for clean builds and the required evidence
for the affected change.
