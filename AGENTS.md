# eCapture repository guide

eCapture uses eBPF on Linux and Android to capture TLS packets and secrets
and reconstruct application messages. Auxiliary probes cover NSPR, shells and SQL.
This is the canonical guide for coding agents. Nested `AGENTS.md` files refine
their subtrees. `CLAUDE.md` and `.github/copilot-instructions.md` point here.

## Project priorities

- **Core probes** (`tls`, `gotls`, `gnutls`) take priority for new features
  and bug fixes.
- **All other probes** (`nspr`, `bash`, `zsh`, `mysqld`, `postgres`) receive
  bug fixes only. Preserve their existing behavior when changing shared code.
- **Keep changes minimal.** Reuse existing code, tests and scripts. Add files,
  dependencies or abstractions only when necessary for the requested outcome.
- **LoongArch64 runner results are advisory.** Never block mainline merges on
  the self-hosted `loong64-e2e` job. Report failures, skips and pending runs
  accurately. Keep other CI gates and strict test assertions intact.

For core text development, examples, eCaptureQ/Web UI integration and primary
acceptance, use the CLI and HTTP default `--model text --text-source pcapng`
and verify SDK-decoded messages. Keep `--text-source hook` working during its
gradual deprecation. TLS secret hooks remain essential. In promotional material
give core TLS roughly 80% of the attention and auxiliary probes 20%.

## Before you start

- Check `git status --short --branch` and preserve unrelated work. Trace the
  affected path and identify the test that demonstrates the expected behavior.
- The default branch is `master`. Name new branches `<PR type>/<change summary>`,
  for example `bugfix/add-nil-check`. Use the PR type (such as `feat`, `bugfix`,
  `docs`, `test` or `chore`) as the only prefix and a concise kebab-case summary.
- Read `AGENTS.local.md` if present before choosing a host, building, testing,
  cross-compiling or working remotely. It is optional, stays uncommitted and
  grants no access or policy exceptions. Keep machine details private and
  credentials out of both local context and [the template](AGENTS.local.example.md).
- **Linux hosts only** for Make, compilation, linking, generation, lint,
  tests and execution, including Android builds. On macOS and Windows use
  only editing, direct formatting and read-only inspection.
- On an authorized remote builder verify OS, kernel, architecture, path, branch,
  commit, worktree, submodules and synchronization before use. Never assume
  local edits are present or overwrite unknown remote changes.
- Keep raw captures, argv, commands, SQL and keylogs out of operational logs.
  Redact logs and test artifacts before sharing. Follow [SECURITY.md](SECURITY.md).
- Only stage, commit, push, open a PR, tag, publish or release on explicit
  request. Never commit unredacted capture data or machine-local details.

## Locate the change

Read the relevant sections for each affected area. Trust source and tests
over older prose or task plans. For builds and E2E follow the checked-out
build files, workflows and maintained harness.

| Task | Start with | Read |
| --- | --- | --- |
| Runtime, dispatch, output | `cli/cmd/root.go`, `internal/domain/`, `internal/probe/base/`, `internal/events/`, `internal/output/` | [Architecture](docs/agent/architecture.md) and [output pipeline](docs/agent/output-pipeline.md) |
| CLI and HTTP reload | `cli/cmd/`, `cli/http/`, `internal/config/common.go` | [Config changes](docs/agent/probe-development.md#change-a-cli-or-configuration-field) and [HTTP API](docs/remote-config-update-api.md) |
| Probes, ABI, generated code | `internal/factory/`, `internal/probe/`, `kern/`, `variables.mk` | [Probe development](docs/agent/probe-development.md) |
| Protocol and receivers | `internal/output/stream/`, `protobuf/v2/validate.go`, `examples/ecaptureq_client/` | [Forwarding](docs/event-forward-api.md), [wire format](protobuf/PROTOCOLS.md), [generation](protobuf/README.md) |
| Build, formatting, tests, CI, releases | `go.mod`, `Makefile`, `variables.mk`, `functions.mk`, `builder/`, `.github/workflows/` | [Build and verification](docs/agent/build-test.md) and [E2E](test/e2e/README.md) |

### Commands and probes

Linux supports all eight commands. Android includes `tls`, `gotls` and `bash`.
Check both `ecap_android` build constraints and `variables.mk` targets.

| Command (alias) | Under `internal/probe/` | What to check |
| --- | --- | --- |
| `tls` (`openssl`) | `openssl` | OpenSSL/BoringSSL mappings in `libs.go` (`sslVersionBpfMap`), `boringssl_symbol.go`, `kern/openssl*_kern.c` and `kern/boringssl*_kern.c` |
| `gotls` (`tlsgo`) | `gotls` | Go TLS symbols in `config_symbol.go`, `go_instructions_*.go` and `kern/gotls_kern.c`. External linking can move `runtime.text` past the start of ELF `.text`. |
| `gnutls` (`gnu`) | `gnutls` | Patch-specific offsets in `config.go` (`gnuTLSVersionAssets`) and `kern/gnutls_*_kern.c` |
| `nspr` (`nss`) | `nspr` | NSS/NSPR reads and writes, wired by `cli/cmd/nss.go` |
| `bash`, `zsh` | `bash`, `zsh` | Shell commands. Zsh has no HTTP reload route. |
| `mysqld`, `postgres` | `mysql`, `postgres` | MySQL/MariaDB and PostgreSQL queries |

## Follow a capture

```text
main.go → cli.Start → cmd.Execute → Cobra RunE → runConfiguredProbe → runProbe
  → startProbeGeneration → Validate → factory.CreateProbe → Initialize → Start
  → embedded eBPF → uprobes, kprobes, TC → perf/ringbuf readers
  → EventDecoder.Decode → optional EventPreprocessor → Dispatcher.Dispatch
      packets + secrets → low-latency pcapng → ecapture_decryptor → TEXT
      hook or auxiliary text → PublisherHandler → TEXT
      native encoder → local ByteSink + network KEYLOG or PCAPNG
```

The CLI supplies typed publishers and sets `SuppressDefaultText`. The fallback
`TextHandler`, `pkg/event_processor/` and `internal/output/encoders/` are outside
the production CLI text path. If a probe starts but produces no events,
[trace the asset, attachments, maps and readers](docs/agent/probe-development.md#no-event-troubleshooting-order).

### CLI and reload

- Pass shared fields through `runConfiguredProbe` and `config.CommonConfig`.
  HTTP applies `CommonConfigPatch` to a fresh module config. Distinguish omitted
  fields from explicit zero values. CLI `--mapsize` counts pages while HTTP
  `per_cpu_map_size` counts bytes. Keep `Validate` idempotent.
- `runProbe` owns signals, listeners and outputs. Keep borrowed
  `output.RuntimeDependencies` out of JSON. Core HTTP factories reject removed
  routing/rotation fields and process-lifetime settings even when null.
- Validate the same-probe candidate before stopping capture. Reattach outputs
  with a fresh context. Acknowledge success only after startup. On failure,
  try the previous configuration and report the error. Drain then close each
  generation's network connections.
- Preserve explicit `-i` choices, including `-i lo` for loopback. For packets,
  `internal/config/capture_interface.go` prefers a usable default-route Ethernet
  interface, then traffic counters, then an up interface. Log the choice,
  reason and override at startup.

### Probes and binary events

- CLI imports run each `register.go` initializer. Register only at package init.
  Duplicate-registration errors are currently discarded.
- Match C `SEC` and function to manager `Section` and `EbpfFuncName`, binary and
  symbol/offset to `BinaryPath` and `AttachToFuncName`/`UAddress`, and globals
  to `ConstantEditor`. Wire every event map to its manager, decoder and reader.
  Respect verifier bounds, stack limits and old-kernel helper availability.
- Change C records and Go `DecodeFromBytes` together. Preserve order, widths,
  signedness, byte order, arrays and padding. Check lengths and discriminators
  before slicing. Allow trailing perf alignment bytes.
- For TC, match `kern/tc.h` to all three TLS `event_packet.go` decoders.
  A 48-byte little-endian header precedes 0–256 argv bytes and exactly
  `PacketLen` packet bytes. Preserve endpoint attribution, PID/Comm trailer
  and argv comments in `internal/output/pcapng/session.go`.
- Align version mappings, `variables.mk` targets and `BaseProbe.SelectBytecode`
  keys (`*_kern_core.o`, `*_kern_noncore.o`). Auto mode (`--btf=0`) uses
  [cached BTF detection](internal/probe/bytecode/selector.go) when needed.
  Explicit CO-RE (`1`) and non-CO-RE (`2`) fail if unavailable. Android `tls`
  CO-RE uses running-kernel vmlinux BTF.

### Dispatch and shutdown

- Consume private records before dispatch. OpenSSL connection records enrich
  events through the PID/FD cache. Keep reorder per perf reader/map using
  BPF monotonic time.
- Dispatch revalidates events and selects handlers via `Supports`. Calls are
  synchronous and unordered. Make handlers and writers safe for concurrent
  readers. Join ordinary errors, fail on zero matches and stop immediately
  on `PipelineError`.
- An unexpected SDK return during capture, even nil or EOF, must stop delivery,
  call `BaseProbe.Fail`, wake `runProbe` without another event, log once safely
  and exit nonzero. Connection diagnostics alone are nonfatal. Check the full
  [shutdown error](docs/agent/output-pipeline.md#decryption-termination-and-diagnostics).
  Only after the SDK reads the local pipe EOF may an isolated connection
  failure summary be reported as a warning. Keep mixed failures fatal.
- The CLI cancels the context, then calls `Stop` and `Close`. Concrete probes
  release their eBPF manager and module resources. Use `TrackReader` and
  `GoReaderLoop` or equivalent helpers. `BaseProbe.Close` unblocks and joins
  readers before the dispatcher closes handlers. Handlers own primary sinks
  and sessions and borrow publishers. Keep close idempotent and safe after
  partial initialization.

## Output contracts

`--output` is repeatable. Explicit destinations replace the default `stdout`.
Files, FIFOs and outgoing TCP under `--output` use Protobuf v2 JSON Lines.
Separate operational `PROCESS_LOG` from captured `EVENT`. Terminals prefix each
text event once, preserve payload bytes and label each log or NSS line.

| Mode | Local artifact | Terminal | File/FIFO `--output` | Network event |
| --- | --- | --- | --- | --- |
| Text from pcapng | Optional `--pcapfile`, `--keylogfile` | Logs + SDK text | Logs + TEXT | Decoded TEXT with metadata |
| Text from hook | None required | Logs + hook text | Logs + TEXT | Hook TEXT |
| Keylog | Require `--keylogfile` | Logs + NSS lines | Logs only | Encoded NSS bytes |
| Pcapng | Require `--pcapfile`, optional `--keylogfile` | Logs only | Logs only | Encoded pcapng bytes |

- For HTTP/WebSocket, QUIC, raw chunks and opt-in protocol decoders, trace
  `cli/cmd/output_flags.go` → `internal/config/decrypt.go` →
  `internal/output/decrypt/sink.go`. These options require text from pcapng.
  Preserve argv, truncation and TLS metadata alongside the payload.
- `--stream-listen ws://host:port/path` serves binary Protobuf v2 and requires
  `ecapture.v2`. Clients receive current `collector_info` and recent logs.
  Late pcapng clients get fresh headers and future packets/secrets only.
  `--config-listen` enables HTTP updates separately. Outgoing WS/WSS is
  unsupported. The old `--listen`, `--ecaptureq`, `--eventaddr`, `--logaddr`
  and rotation flags were removed without aliases.
- Reject duplicate or aliased paths before opening sinks. Native files truncate
  at startup and append on reload/rollback with fresh pcapng sections. Regular
  JSON files append immediately, batch disk syncs and sync the remainder on close.
- Open a reader before capture on pre-created FIFOs. Retain the first error,
  bound writes/flushes to five seconds and never reconnect or fsync. Native
  readers must stay open across reload EOF.

## Verify the change

Apply every relevant row. A build or unit test alone cannot prove capture.

| Change | Minimum evidence |
| --- | --- |
| Documentation only | Check paths, links, commands and claims against source. No build required. |
| Go logic | Format touched files, run targeted tests, `go test -v -race ./...` and [production-tag lint](docs/agent/build-test.md#unit-tests-and-lint) with real assets and libpcap. |
| Decoder or ABI | Add byte-level zero, short, malformed, maximum and padded samples. For TC run `TestPacketProcessABIAndClone` in all three modules. |
| eBPF C or manager | Clean-build `make core` and `make nocore` separately for each affected architecture. |
| Library mapping or symbol | Test detection, offsets, both asset variants and capture with the real library or binary. |
| CLI, output, capture or protocol | Run relevant strict E2E cases on a real target kernel. Verify content, metadata, channel isolation, reload and final drain. |
| Build or CI | Check affected regressions in `test/build/`, workflow behavior, permissions and fork isolation. |

### Linux commands

Minimum kernels are x86_64 4.18, aarch64 5.5 and Linux-only loongarch64 6.6.
Changed build/test scripts must reject unsupported OS, architecture and kernel
combinations before eBPF work. Follow the [build recipes](docs/agent/build-test.md#canonical-build-recipes)
for toolchains, prepared headers and cross builds.

- Initialize `lib/libpcap` with `git submodule update --init --recursive` on a
  fresh checkout. `TARGET_ARCH` selects `amd64`, `arm64` or `loong64`.
  `CROSS_ARCH` applies only if `TARGET_ARCH` is unset. Android uses `ANDROID=1`
  with `GOOS=linux`.
- Validate serially. Run `make clean` then `make all` with the same target
  settings. Clean again when changing target, toolchain or asset mode.
  `make build` includes assets. Never parallelize `assets`, `assets_core` and
  `assets_noncore` for one target.
- Default Go tests use stub assets. Production tags are
  `linux,netgo,ebpfassets,dynamic` or `ecap_android,netgo,ebpfassets,dynamic`.
  Run `make all` before production lint and `make test-race`. The latter
  expects both asset variants by default.
- Preserve [kernel compatibility flags](docs/agent/build-test.md#kernel-headers-for-non-co-re-and-cross-builds)
  and the [Loong64 toolchain and runner boundaries](docs/loong64-support.md).
  Keep fork builds read-only and secret-free. Limit scanner writes. Never run
  untrusted code or artifacts in privileged write-back jobs. Native LoongArch
  CI covers CO-RE OpenSSL/GoTLS on trusted refs only. Preserve cleanup on
  success, failure and cancellation.

For CLI and output changes, start with the affected packages. The second
command covers the receiver example, a separate Go module.

```sh
go test -race ./cli/cmd ./cli/http ./internal/events \
  ./internal/probe/base/... ./internal/output/... ./protobuf/v2
(cd examples/ecaptureq_client && go test -race ./...)
```

### Strict capture checks

Probe loading needs root or [documented capabilities](docs/minimum-privileges.md).
The [Linux harness](test/e2e/README.md#linux) needs root on Ubuntu 22.04+ or
Debian 13+, a matching binary and Wireshark tools 4.4+. After a native build,
select affected cases or omit both filters for the full TLS matrix.

```sh
sudo env PATH="$PATH" E2E_MODULES=tls E2E_MODES=text bash test/e2e/run_e2e.sh
```

Check live plaintext before shutdown, NSS keys against an independent capture
and pcapng using only its embedded TLS Decryption Secrets Blocks. Never weaken
verifier, security, sample-loss or E2E checks. [Android E2E](docs/agent/build-test.md#android-e2e)
uses Conscrypt/BoringSSL with hook text. Verify decoded text separately.
Bash/Zsh/MySQL and PostgreSQL suites still use removed output flags.

## Review the diff

- Keep `github.com/gojue/ecapture/v2` imports and the `github.com/google/gopacket`
  replacement. Use `internal/errors` and `internal/logger` in probes and zerolog
  in the CLI. Preserve wrapped causes. Format only touched files with `gofmt`,
  `goimports` or the exact clang-format `STYLE` in `variables.mk`.
- Never hand-edit or commit `.build/`, `bytecode/*.o`, `bytecode/*.d`,
  `assets/ebpf_probe_<target>_<goarch>_bindata.go`, generated LoongArch
  `vmlinux.h`, `bin/ecapture` or `coverage.out`. Regenerate tracked
  `protobuf/gen/v2/` from `protobuf/proto/v2/ecaptureq.proto` and
  `cli/http/status_string.go` from `cli/http/resp.go`. Preserve existing SPDX
  headers and the Apache-2.0 [license](LICENSE).
- Follow [CONTRIBUTING.md](CONTRIBUTING.md) for commits, with a `<package>: <what changed>`
  subject of at most 70 characters and the reason in the body. Use English for
  commits and GitHub PRs unless requested otherwise.
- Keep this file and affected guides in sync when paths, commands, contracts
  or limitations change. Check `README.md` and `README-zh_Hans.md` for user-facing
  changes. Review `git diff` and `git diff --check`. Report changed behavior,
  checks run, results and exact skipped commands with reasons.
