// Copyright 2022 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package base

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"
	manager "github.com/gojue/ebpfmanager"
	"github.com/google/gopacket/layers"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/events"
	"github.com/gojue/ecapture/v2/internal/logger"
	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
	"github.com/gojue/ecapture/v2/internal/output/pcapng"
	"github.com/gojue/ecapture/v2/internal/output/writers"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
	"github.com/gojue/ecapture/v2/internal/probe/bytecode"
	pkgebpf "github.com/gojue/ecapture/v2/pkg/util/ebpf"
)

const (
	TcFuncNameIngress = "ingress_cls_func"
	TcFuncNameEgress  = "egress_cls_func"
)

// ConfigureTC keeps both classifiers and the injected pcap filter on the
// same link layer. Hook text and keylog managers have no TC probes.
func ConfigureTC(m *manager.Manager, opts *manager.Options, filter string) {
	for _, probe := range m.Probes {
		if probe.EbpfFuncName != TcFuncNameIngress {
			continue
		}
		link := pcapng.InterfaceLinkType(probe.Ifname)
		// Kernels before 5.2 cannot rewrite .rodata and have no constant editors.
		if link == layers.LinkTypeRaw && len(opts.ConstantEditors) != 0 {
			opts.ConstantEditors = append(opts.ConstantEditors, manager.ConstantEditor{Name: "if_is_l3", Value: uint32(1)})
		}
		if filter != "" {
			functions := []string{TcFuncNameIngress, TcFuncNameEgress}
			m.InstructionPatchers = pkgebpf.PrepareInsnPatchersForLinkType(functions, filter, link)
		}
		return
	}
}

// BaseProbe provides common functionality for all probes.
// Concrete probes should embed this struct and implement probe-specific logic.
type BaseProbe struct {
	name         string
	logger       *logger.Logger
	ctx          context.Context
	cancel       context.CancelCauseFunc
	failureMu    sync.Mutex
	failure      error
	closeOnce    sync.Once
	closeErr     error
	config       domain.Configuration
	dispatcher   domain.EventDispatcher
	selector     *bytecode.Selector
	newSelector  func(requestedMode, assetMode uint8) *bytecode.Selector
	isRunning    atomic.Bool
	readers      []io.Closer
	readerLoopsW sync.WaitGroup // perf/ringbuf read goroutines; see GoReaderLoop
}

// NewBaseProbe creates a new BaseProbe instance.
func NewBaseProbe(name string) *BaseProbe {
	return &BaseProbe{
		name:        name,
		newSelector: bytecode.NewSelector,
		readers:     make([]io.Closer, 0),
	}
}

// Initialize sets up the probe with configuration and dependencies.
func (p *BaseProbe) Initialize(ctx context.Context, cfg domain.Configuration) error {
	if cfg == nil {
		return errors.NewConfigurationError("configuration cannot be nil", nil)
	}

	if err := cfg.Validate(); err != nil {
		return errors.NewConfigurationError("invalid configuration", err)
	}

	p.ctx, p.cancel = context.WithCancelCause(ctx)
	p.config = cfg

	// CLI and probes borrow one process-lifetime operational logger graph.
	p.logger = logger.New(os.Stderr, p.config.GetDebug()).WithProbe(p.name)
	var runtimeOutput *outputpipeline.RuntimeDependencies
	if provider, ok := cfg.(interface {
		GetRuntimeOutput() *outputpipeline.RuntimeDependencies
	}); ok {
		runtimeOutput = provider.GetRuntimeOutput()
		if runtimeOutput != nil && runtimeOutput.OperationalLogger != nil {
			p.logger = runtimeOutput.OperationalLogger.WithProbe(p.name)
		}
	}

	if p.selector == nil {
		p.selector = p.newSelector(
			p.config.GetBTF(),
			p.config.GetByteCodeFileMode(),
		)
	} else if p.selector.RequestedMode() != p.config.GetBTF() ||
		p.selector.AssetMode() != p.config.GetByteCodeFileMode() {
		return errors.NewConfigurationError(
			"bytecode mode cannot change after probe initialization",
			fmt.Errorf(
				"resolved request=%d assets=%d, new request=%d assets=%d",
				p.selector.RequestedMode(),
				p.selector.AssetMode(),
				p.config.GetBTF(),
				p.config.GetByteCodeFileMode(),
			),
		)
	}
	resolvedMode, err := p.selector.Resolve()
	if err != nil {
		return errors.NewConfigurationError("failed to resolve eBPF bytecode mode", err)
	}
	p.logger.Info().
		Uint8("btf_mode", p.config.GetBTF()).
		Str("asset_mode", config.ByteCodeFileModeName(p.config.GetByteCodeFileMode())).
		Str("resolved_mode", resolvedMode.String()).
		Msg("eBPF bytecode mode resolved")

	p.logger.Info().
		Uint64("pid", p.config.GetPid()).
		Uint64("uid", p.config.GetUid()).
		Msg("Probe initialized")

	dispatcher := events.NewDispatcher(p.Logger())
	dispatcher.SetFailureSource(p.RuntimeError)
	format := captureFormat(cfg)
	if usesTextOutput(cfg) && (runtimeOutput == nil || !runtimeOutput.SuppressDefaultText) {
		textWriter, err := writers.NewWriterFactory().CreateEventSink(writers.EventSinkOptions{
			Address:      cfg.GetEventCollectorAddr(),
			Format:       writers.EventFormatText,
			RotateConfig: writers.NewRotateConfig(cfg.GetEventRotation()),
		})
		if err != nil {
			return fmt.Errorf("failed to create text event sink: %w", err)
		}
		textHandler := handlers.NewTextHandler(textWriter, p.config.GetHex())
		if err := dispatcher.Register(textHandler); err != nil {
			_ = textWriter.Close()
			return fmt.Errorf("failed to register text handler: %w", err)
		}
		p.Logger().Info().Str("sink", textWriter.Name()).Msg("Text event sink created")
	}
	if runtimeOutput != nil && !usesPcapngTextSource(cfg) && format == domain.CaptureFormatText {
		for _, sink := range runtimeOutput.EventSinks {
			publisher, err := handlers.NewPublisherHandler(sink, format, p.config.GetHex())
			if err != nil {
				_ = dispatcher.Close()
				return fmt.Errorf("failed to create captured event publisher: %w", err)
			}
			if err := dispatcher.Register(publisher); err != nil {
				_ = dispatcher.Close()
				return fmt.Errorf("failed to register captured event publisher: %w", err)
			}
		}
	}

	// Create dispatcher
	p.dispatcher = dispatcher

	return nil
}

func usesTextOutput(cfg domain.Configuration) bool {
	modeConfig, ok := cfg.(domain.CaptureModeConfiguration)
	return (!ok || handlers.IsModeText(modeConfig.GetCaptureMode())) && !usesPcapngTextSource(cfg)
}

func usesPcapngTextSource(cfg domain.Configuration) bool {
	modeConfig, ok := cfg.(domain.CaptureModeConfiguration)
	if !ok {
		return false
	}
	sourceConfig, ok := cfg.(domain.TextSourceConfiguration)
	return ok && handlers.IsPcapngText(modeConfig.GetCaptureMode(), sourceConfig.GetTextSource())
}

func captureFormat(cfg domain.Configuration) domain.CaptureFormat {
	modeConfig, ok := cfg.(domain.CaptureModeConfiguration)
	if !ok || handlers.IsModeText(modeConfig.GetCaptureMode()) {
		return domain.CaptureFormatText
	}
	if handlers.IsModeKeylog(modeConfig.GetCaptureMode()) {
		return domain.CaptureFormatKeylog
	}
	return domain.CaptureFormatPcapng
}

// Start begins the probe's operation.
// Concrete probes should override this method to implement probe-specific startup.
func (p *BaseProbe) Start(ctx context.Context) error {
	if p.isRunning.Load() {
		return errors.NewProbeStartError(p.name, fmt.Errorf("probe already running"))
	}

	p.isRunning.Store(true)
	p.logger.Info().Msg("Probe started")
	return nil
}

// Stop gracefully stops the probe.
func (p *BaseProbe) Stop(ctx context.Context) error {
	if !p.isRunning.Load() {
		return nil
	}

	p.isRunning.Store(false)
	p.logger.Info().Msg("Probe stopped")
	return nil
}

// SelectBytecode returns the stable, embedded bytecode key resolved during
// Initialize.
func (p *BaseProbe) SelectBytecode(baseName string) (string, error) {
	if p.selector == nil {
		return "", errors.NewConfigurationError("bytecode selector is not initialized", nil)
	}
	return p.selector.Select(baseName)
}

// Fail stops reader dispatch and wakes the CLI even without another event.
// It never closes resources from a worker: the CLI remains the cleanup owner.
func (p *BaseProbe) Fail(err error) {
	if err == nil {
		return
	}
	p.failureMu.Lock()
	defer p.failureMu.Unlock()
	if p.failure == nil {
		p.failure = err
		p.cancel(err)
	}
}
func (p *BaseProbe) RuntimeError() error {
	p.failureMu.Lock()
	defer p.failureMu.Unlock()
	return p.failure
}
func (p *BaseProbe) RuntimeDone() <-chan struct{} { return p.ctx.Done() }

// Close releases all resources once, after unblocking and joining readers.
func (p *BaseProbe) Close() error {
	p.closeOnce.Do(func() { p.closeErr = p.close() })
	return p.closeErr
}

func (p *BaseProbe) close() error {
	if p.cancel != nil {
		p.cancel(context.Canceled)
	}
	p.isRunning.Store(false)
	var closeErrors []error

	// Close all readers in reverse order
	for i := len(p.readers) - 1; i >= 0; i-- {
		if err := p.readers[i].Close(); err != nil {
			closeErrors = append(closeErrors, err)
			if p.logger != nil {
				p.logger.Warn().
					Err(err).
					Int("reader_index", i).
					Msg("Failed to close reader")
			}
		}
	}

	p.readers = nil

	// Reader Close() unblocks rd.Read(); read loops may still run deferred work
	// (e.g. userland perf reorder flush) that calls Dispatch. Wait before closing dispatcher.
	p.readerLoopsW.Wait()

	if p.dispatcher != nil {
		err := p.dispatcher.Close()
		if err != nil {
			closeErrors = append(closeErrors, err)
			if p.logger != nil && !errors.IsPipelineError(err) {
				p.logger.Warn().Err(err).Msg("Failed to close dispatcher")
			}
		}
	}
	if p.logger != nil {
		p.logger.Info().Msg("Probe closed")
	}
	return stderrors.Join(closeErrors...)
}

// Name returns the probe's identifier.
func (p *BaseProbe) Name() string {
	return p.name
}

// IsRunning returns whether the probe is currently active.
func (p *BaseProbe) IsRunning() bool {
	return p.isRunning.Load()
}

// Events returns the eBPF maps used for event collection.
// Concrete probes should override this method.
func (p *BaseProbe) Events() []*ebpf.Map {
	return nil
}

// Config returns the probe's configuration.
func (p *BaseProbe) Config() domain.Configuration {
	return p.config
}

// Logger returns the probe's logger.
func (p *BaseProbe) Logger() *logger.Logger {
	return p.logger
}

// Dispatcher returns the event dispatcher.
func (p *BaseProbe) Dispatcher() domain.EventDispatcher {
	return p.dispatcher
}

// TrackPerfReader registers a perf/ringbuf reader to be closed in Close().
func (p *BaseProbe) TrackPerfReader(c io.Closer) {
	if c == nil {
		return
	}
	p.readers = append(p.readers, c)
}

func (p *BaseProbe) SetDispatcher(dispatcher domain.EventDispatcher) {
	p.dispatcher = dispatcher
}

// Context returns the probe's context.
func (p *BaseProbe) Context() context.Context {
	return p.ctx
}

// StartPerfEventReader starts a perf event reader for the given map.
func (p *BaseProbe) StartPerfEventReader(em *ebpf.Map, decoder domain.EventDecoder) error {
	if em == nil {
		return errors.New(errors.ErrCodeEBPFMapAccess, "eBPF map cannot be nil")
	}
	if decoder == nil {
		return errors.New(errors.ErrCodeConfiguration, "event decoder cannot be nil")
	}

	mapSize := p.config.GetPerCpuMapSize()
	rd, err := perf.NewReader(em, mapSize)
	if err != nil {
		return errors.NewEBPFAttachError(em.String(), err)
	}

	p.TrackReader(rd)

	reorderRequested, lagNs := p.config.GetPerfReorder()
	reorderEnabled := reorderRequested && p.decoderSupportsPerfReorder(em, decoder)
	if reorderEnabled {
		p.logger.Info().
			Str("map", em.String()).
			Int("size_mb", mapSize/1024/1024).
			Bool("perf_reorder", true).
			Uint64("perf_reorder_lag_ns", lagNs).
			Msg("Perf event reader started")
		p.GoReaderLoop(func() { p.perfEventLoopOrdered(rd, em, decoder, lagNs) })
		return nil
	}

	p.logger.Info().
		Str("map", em.String()).
		Int("size_mb", mapSize/1024/1024).
		Bool("perf_reorder", false).
		Msg("Perf event reader started")
	if reorderRequested {
		p.logger.Debug().
			Str("map", em.String()).
			Msg("perf_reorder ignored: event decoder has no bpf monotonic timestamp")
	}
	p.GoReaderLoop(func() { p.perfEventLoop(rd, em, decoder) })
	return nil
}

func (p *BaseProbe) decoderSupportsPerfReorder(em *ebpf.Map, decoder domain.EventDecoder) bool {
	ev, ok := decoder.GetDecoder(em)
	if !ok {
		return false
	}
	if _, ok := domain.AsMonoNsEvent(ev); !ok {
		return false
	}
	return true
}

// GoReaderLoop runs fn in a goroutine tracked for shutdown ordering: Close() closes
// perf/ringbuf readers first, waits for all GoReaderLoop goroutines to exit, then
// closes the dispatcher. Probes must use this for read loops that may Dispatch after
// Read returns (e.g. deferred flush).
func (p *BaseProbe) GoReaderLoop(fn func()) {
	p.readerLoopsW.Add(1)
	go func() {
		defer p.readerLoopsW.Done()
		fn()
	}()
}

// TrackReader registers a reader to be closed when the probe shuts down.
// Probes that implement a custom perf read loop should call TrackReader with the same reader
// instance they pass to the goroutine, matching StartPerfEventReader lifecycle.
func (p *BaseProbe) TrackReader(c io.Closer) {
	if c == nil {
		return
	}
	p.readers = append(p.readers, c)
}

// perfEventLoop reads events from a perf buffer.
func (p *BaseProbe) perfEventLoop(rd *perf.Reader, em *ebpf.Map, decoder domain.EventDecoder) {
	for {
		select {
		case <-p.ctx.Done():
			p.logger.Debug().Msg("Perf event reader stopping")
			return
		default:
		}

		record, err := rd.Read()
		if err != nil {
			if stderrors.Is(err, perf.ErrClosed) {
				return
			}
			p.logger.Warn().Err(err).Msg("Error reading from perf buffer")
			continue
		}

		if record.LostSamples != 0 {
			p.logger.Warn().
				Uint64("lost_samples", record.LostSamples).
				Msg("Perf buffer full, samples lost")
			continue
		}
		event, err := decoder.Decode(em, record.RawSample)
		if err != nil {
			if stderrors.Is(err, errors.ErrEventNotReady) {
				p.logger.Debug().Msg("Event not ready, skipping")
				// Skip incomplete events silently
				continue
			}
			p.logger.Warn().Err(err).Msg("Failed to decode event")
			continue
		}
		if !p.preprocessEvent(decoder, event) {
			continue
		}
		p.logDecodedEvent(event)

		if mn, ok := domain.AsMonoNsEvent(event); ok {
			p.logPerfDispatchDebug("no reorder", mn)
		}
		if err := p.dispatcher.Dispatch(event); err != nil && !errors.IsPipelineError(err) {
			p.logger.Warn().Err(err).Msg("Failed to dispatch event")
		}
	}
}

// Event strings and UUIDs can contain captured data or connection identifiers.
func (p *BaseProbe) logDecodedEvent(event domain.Event) {
	if log := p.logger.Debug(); log.Enabled() {
		log.Str("event_go_type", fmt.Sprintf("%T", event)).Msg("Perf event decoded")
	}
}

func (p *BaseProbe) logPerfDispatchDebug(phase string, mn domain.MonoNsEvent) {
	// Substrings "no reorder" / "after reorder" are relied on by external log verification tools.
	if log := p.logger.Debug(); log.Enabled() {
		log.Msgf("%s perf dispatch (%s) mono_ns=%d", p.name, phase, mn.PerfMonoNs())
	}
}

// preprocessEvent reports whether the event should enter output dispatch.
func (p *BaseProbe) preprocessEvent(decoder domain.EventDecoder, event domain.Event) bool {
	preprocessor, ok := decoder.(domain.EventPreprocessor)
	if !ok {
		return true
	}
	if err := preprocessor.Preprocess(event); err != nil {
		p.logger.Warn().Err(err).Msg("Failed to preprocess event")
	}
	return false
}

// perfRecordReader is the subset of *perf.Reader used by perfEventLoopOrdered.
type perfRecordReader interface {
	Read() (perf.Record, error)
	SetDeadline(t time.Time)
}

func (p *BaseProbe) perfEventLoopOrdered(rd perfRecordReader, em *ebpf.Map, decoder domain.EventDecoder, lagNs uint64) {
	reorder := newPerfLagReorder(lagNs)
	// Keep the closure: flushAll must run when the loop returns, not when the
	// defer statement is evaluated.
	defer func() { p.dispatchReordered(reorder.flushAll()) }()

	for {
		select {
		case <-p.ctx.Done():
			p.logger.Debug().Msg("Perf event reader stopping")
			return
		default:
		}

		// While events are held back, bound the wait so they are emitted
		// after the lag window even if no further samples arrive.
		rd.SetDeadline(nextReadDeadline(reorder.pending(), lagNs, time.Now()))
		record, err := rd.Read()
		if err != nil {
			if stderrors.Is(err, perf.ErrClosed) {
				return
			}
			if isReadTimeout(err) {
				p.dispatchReordered(reorder.flushAll())
				continue
			}
			p.logger.Warn().Err(err).Msg("Error reading from perf buffer")
			continue
		}

		if record.LostSamples != 0 {
			p.logger.Warn().
				Uint64("lost_samples", record.LostSamples).
				Msg("Perf buffer full, samples lost")
			continue
		}
		event, err := decoder.Decode(em, record.RawSample)
		if err != nil {
			if stderrors.Is(err, errors.ErrEventNotReady) {
				p.logger.Debug().Msg("Event not ready, skipping")
				continue
			}
			p.logger.Warn().Err(err).Msg("Failed to decode event")
			continue
		}
		if !p.preprocessEvent(decoder, event) {
			continue
		}
		p.logDecodedEvent(event)

		mn, ok := domain.AsMonoNsEvent(event)
		if !ok {
			if err := p.dispatcher.Dispatch(event); err != nil && !errors.IsPipelineError(err) {
				p.logger.Warn().Err(err).Msg("Failed to dispatch event")
			}
			continue
		}

		p.dispatchReordered(reorder.push(mn))
	}
}

// dispatchReordered dispatches events released by the perf reorder buffer.
// The lag, idle-timeout and shutdown flushes share it so they log alike.
func (p *BaseProbe) dispatchReordered(events []domain.Event) {
	for _, ev := range events {
		if mn, ok := domain.AsMonoNsEvent(ev); ok {
			p.logPerfDispatchDebug("after reorder", mn)
		}
		if err := p.dispatcher.Dispatch(ev); err != nil && !errors.IsPipelineError(err) {
			p.logger.Warn().Err(err).Msg("Failed to dispatch reordered event")
		}
	}
}

// nextReadDeadline returns the read deadline to arm before a perf Read: now+lag
// while the reorder buffer holds events, otherwise no deadline (zero time).
func nextReadDeadline(pending int, lagNs uint64, now time.Time) time.Time {
	if pending > 0 {
		return now.Add(time.Duration(lagNs))
	}
	return time.Time{}
}

// isReadTimeout reports whether a perf Read error is a deadline expiry.
func isReadTimeout(err error) bool {
	return stderrors.Is(err, os.ErrDeadlineExceeded)
}

// StartRingbufReader starts a ringbuf reader for the given map.
func (p *BaseProbe) StartRingbufReader(em *ebpf.Map, decoder domain.EventDecoder) error {
	if em == nil {
		return errors.New(errors.ErrCodeEBPFMapAccess, "eBPF map cannot be nil")
	}
	if decoder == nil {
		return errors.New(errors.ErrCodeConfiguration, "event decoder cannot be nil")
	}

	rd, err := ringbuf.NewReader(em)
	if err != nil {
		return errors.NewEBPFAttachError(em.String(), err)
	}

	p.readers = append(p.readers, rd)

	p.logger.Info().
		Str("map", em.String()).
		Msg("Ringbuf reader started")

	p.GoReaderLoop(func() { p.ringbufEventLoop(rd, em, decoder) })
	return nil
}

// ringbufEventLoop reads events from a ringbuf.
func (p *BaseProbe) ringbufEventLoop(rd *ringbuf.Reader, em *ebpf.Map, decoder domain.EventDecoder) {
	for {
		select {
		case <-p.ctx.Done():
			p.logger.Debug().Msg("Ringbuf reader stopping")
			return
		default:
		}

		record, err := rd.Read()
		if err != nil {
			if stderrors.Is(err, ringbuf.ErrClosed) {
				return
			}
			p.logger.Warn().Err(err).Msg("Error reading from ringbuf")
			continue
		}

		event, err := decoder.Decode(em, record.RawSample)
		if err != nil {
			p.logger.Warn().Err(err).Msg("Failed to decode event")
			continue
		}
		if !p.preprocessEvent(decoder, event) {
			continue
		}

		if err := p.dispatcher.Dispatch(event); err != nil && !errors.IsPipelineError(err) {
			p.logger.Warn().Err(err).Msg("Failed to dispatch event")
		}
	}
}

func (p *BaseProbe) DecodeFun(em *ebpf.Map) (domain.EventDecoder, bool) {
	panic("not implemented")
}
