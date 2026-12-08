// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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

package monitor

import (
	"bytes"
	"context"
	"encoding/binary"
	stderrors "errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"
	manager "github.com/gojue/ebpfmanager"
	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/assets"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/factory"
	"github.com/gojue/ecapture/v2/internal/logger"
	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
	"github.com/gojue/ecapture/v2/internal/output/writers"
	"github.com/gojue/ecapture/v2/internal/probe/base"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
	"github.com/gojue/ecapture/v2/pkg/util/kernel"
)

// Probe implements domain.Probe for the process auto-discovery monitor. It
// watches exec events and attaches keylog uprobes (global, by file identity)
// to newly discovered TLS processes.
type Probe struct {
	*base.BaseProbe

	config     *Config
	watcherMgr *manager.Manager
	engines    map[engineKey]*loadedEngine

	// execCh carries exec events and delayed retries to the run goroutine.
	execCh    chan discoverReq
	done      chan struct{}
	workerWg  sync.WaitGroup
	closeOnce sync.Once
	// pendingRetries counts scheduled, not yet delivered retries.
	pendingRetries atomic.Int32

	// classifyCache maps an executable identity to its ELF-derived stack.
	classifyCache *boundedCache[fileID, Stack]
	// detectCache maps detectKey(stack, id) to the per-file detection.
	detectCache *boundedCache[string, detectEntry]

	// fs locates /proc and the host root; tests point it at a fixture.
	fs procFS
	// Test seams. NewProbe installs the production implementations.
	detectFn      func(Stack) detectFunc
	attachFn      func(Target) error
	classifyExeFn func(string) Stack
}

// NewProbe creates a new monitor probe.
func NewProbe() (*Probe, error) {
	p := &Probe{
		BaseProbe:     base.NewBaseProbe(string(factory.ProbeTypeMonitor)),
		engines:       make(map[engineKey]*loadedEngine),
		execCh:        make(chan discoverReq, 8192),
		done:          make(chan struct{}),
		classifyCache: newBoundedCache[fileID, Stack](classifyCacheMax),
		detectCache:   newBoundedCache[string, detectEntry](detectCacheMax),
		fs:            defaultProcFS,
		detectFn:      detectorFor,
		classifyExeFn: classifyExe,
	}
	p.attachFn = p.attachDefault
	return p, nil
}

// discardLogger backs log() when the probe or engine has no logger yet (for
// example a Probe built directly in a unit test).
var discardLogger = logger.New(io.Discard, false)

// log returns the probe logger, never nil.
func (p *Probe) log() *logger.Logger {
	if p == nil || p.BaseProbe == nil {
		return discardLogger
	}
	if l := p.Logger(); l != nil {
		return l
	}
	return discardLogger
}

// attachDefault loads (or reuses) the engine for t and attaches t to it.
func (p *Probe) attachDefault(t Target) error {
	e, err := p.ensureEngine(t)
	if err != nil {
		p.log().Debug().Err(err).Str("engine", t.Engine).Msg("monitor: engine load failed")
		return err
	}
	if err := e.attach(t); err != nil {
		p.log().Debug().Err(err).Str("path", t.Path).Msg("monitor: attach failed")
		return err
	}
	return nil
}

// Initialize sets up the dispatcher, keylog handler and exec watcher state.
func (p *Probe) Initialize(ctx context.Context, cfg domain.Configuration) error {
	// Type assert before BaseProbe.Initialize so a wrong config type does not
	// leave base logging/output state behind.
	c, ok := cfg.(*Config)
	if !ok {
		return errors.NewConfigurationError("invalid config type for monitor probe", nil)
	}
	if err := p.BaseProbe.Initialize(ctx, cfg); err != nil {
		return err
	}
	p.config = c

	addr := c.GetEventCollectorAddr()
	if addr == "" {
		return errors.NewConfigurationError("monitor keylog mode requires an event destination", nil)
	}
	fileSink, err := writers.NewWriterFactory().CreateEventSink(writers.EventSinkOptions{
		Address:      addr,
		Format:       writers.EventFormatKeylog,
		Append:       c.GetRuntimeOutput() != nil && c.GetRuntimeOutput().AppendArtifacts,
		RotateConfig: writers.NewRotateConfig(c.GetEventRotation()),
	})
	if err != nil {
		return fmt.Errorf("failed to create keylog sink: %w", err)
	}
	var eventSinks []domain.CapturedEventSink
	if runtime := c.GetRuntimeOutput(); runtime != nil {
		eventSinks = runtime.EventSinks
	}
	sink, err := outputpipeline.NewNativeSink(fileSink, domain.CaptureFormatKeylog, eventSinks, p.Fail)
	if err != nil {
		_ = fileSink.Close()
		return fmt.Errorf("create native keylog publisher: %w", err)
	}
	keylogWriter := writers.NewKeylogWriter(sink)
	keylogHandler := handlers.NewKeylogHandler(keylogWriter)
	if err := p.BaseProbe.Dispatcher().Register(keylogHandler); err != nil {
		_ = keylogWriter.Close()
		return fmt.Errorf("failed to register keylog handler: %w", err)
	}
	p.log().Info().
		Str("keylog_sink", sink.Name()).
		Bool("scan_initial", c.ScanInitial).
		Int("rescan_interval_sec", c.RescanIntervalSec).
		Msg("monitor probe initialized")
	return nil
}

// Start begins the exec watcher and, optionally, scans already-running processes.
func (p *Probe) Start(ctx context.Context) error {
	if err := p.BaseProbe.Start(ctx); err != nil {
		return err
	}
	if !p.config.EnableGlobalVar() && p.config.GetUid() != 0 {
		// Kernel < 5.2 cannot rewrite .rodata globals. Discovery still honors
		// --pid in user space, but nothing filters by uid.
		p.log().Warn().Uint64("uid", p.config.GetUid()).
			Msg("UID filter is not supported on kernel < 5.2, --uid filter will be ignored")
	}
	if err := p.startWatcher(); err != nil {
		return err
	}
	p.preloadEngines()
	p.workerWg.Add(1)
	go p.run()
	p.log().Info().Msg("monitor probe started successfully")
	return nil
}

func (p *Probe) startWatcher() error {
	bpfFileName, err := p.BaseProbe.SelectBytecode("bytecode/" + p.config.GetBPFFileName())
	if err != nil {
		return errors.NewEBPFLoadError("monitor bytecode selection", err)
	}
	buf, err := assets.Asset(bpfFileName)
	if err != nil {
		return errors.NewEBPFLoadError(bpfFileName, err)
	}

	p.watcherMgr = &manager.Manager{
		Probes: []*manager.Probe{{
			Section:          "tracepoint/sched/sched_process_exec",
			EbpfFuncName:     "monitor_exec",
			AttachToFuncName: "sched_process_exec",
		}},
		Maps: []*manager.Map{{Name: "monitor_events"}},
	}
	if err := p.watcherMgr.InitWithOptions(bytes.NewReader(buf), p.getManagerOptions()); err != nil {
		// The manager has no collection; Stop would panic. Clear it so Close skips it.
		p.watcherMgr = nil
		return errors.NewEBPFLoadError("monitor manager init", err)
	}
	if err := p.watcherMgr.Start(); err != nil {
		return errors.NewEBPFAttachError("monitor manager start", err)
	}

	em, found, err := p.watcherMgr.GetMap("monitor_events")
	if err != nil || !found {
		return fmt.Errorf("monitor: monitor_events map not found: %w", err)
	}
	rd, err := perf.NewReader(em, p.config.enginePerCpuMapSize())
	if err != nil {
		return errors.NewEBPFAttachError("monitor perf reader", err)
	}
	p.log().Info().Int("size_kb", p.config.enginePerCpuMapSize()/1024).Msg("monitor: exec perf reader started")
	p.TrackReader(rd)
	p.GoReaderLoop(func() { p.execLoop(rd) })
	return nil
}

func (p *Probe) execLoop(rd *perf.Reader) {
	for {
		rec, err := rd.Read()
		if err != nil {
			if stderrors.Is(err, perf.ErrClosed) {
				return
			}
			p.log().Debug().Err(err).Msg("monitor: exec reader error")
			continue
		}
		pid, ok := p.handleExecRecord(rec)
		if !ok {
			continue
		}
		select {
		case p.execCh <- discoverReq{pid: pid}:
		case <-p.done:
			return
		}
	}
}

// handleExecRecord decodes one exec perf record into a pid. It returns ok=false
// when the record only reports lost samples or is too short to decode.
func (p *Probe) handleExecRecord(rec perf.Record) (pid int, ok bool) {
	if rec.LostSamples != 0 {
		p.log().Warn().Uint64("lost_samples", rec.LostSamples).
			Msg("monitor: exec perf buffer full, exec events lost (use --rescan-interval to recover)")
		return 0, false
	}
	// struct monitor_exec_event: u32 pid, u32 uid, char comm[16]. Perf may
	// append alignment padding, so only a minimum length is enforced.
	if len(rec.RawSample) < 8 {
		return 0, false
	}
	pid = int(binary.LittleEndian.Uint32(rec.RawSample[0:4]))
	comm := ""
	if len(rec.RawSample) >= 24 {
		c := rec.RawSample[8:24]
		if i := bytes.IndexByte(c, 0); i >= 0 {
			c = c[:i]
		}
		comm = string(c)
	}
	p.log().Debug().Int("pid", pid).Str("comm", comm).Msg("monitor: exec event")
	return pid, true
}

// run is the single discovery goroutine. It performs the optional initial scan
// and then drains exec events, so discover()/ensureEngine() are never called
// concurrently (p.engines and BaseProbe readers are not internally locked).
func (p *Probe) run() {
	defer p.workerWg.Done()
	if p.config.ScanInitial {
		p.rescan(true)
	}
	var tick <-chan time.Time
	if p.config.RescanIntervalSec > 0 {
		t := time.NewTicker(time.Duration(p.config.RescanIntervalSec) * time.Second)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case req := <-p.execCh:
			p.handleDiscover(req)
		case <-tick:
			p.rescan(false)
		case <-p.done:
			return
		}
	}
}

// classify is like Classify but caches the (expensive) ELF inspection of the
// executable by its file identity, so a re-exec of the same binary from any
// path or container skips it and a different binary at the same path does not.
func (p *Probe) classify(pi ProcInfo) []Stack {
	return classifyWith(pi, func(resolved string) Stack {
		cacheable := !pi.ExeID.IsZero() && !pi.ExeDeleted && !pi.exeIDFromStat
		if cacheable {
			if s, ok := p.classifyCache.get(pi.ExeID); ok {
				return s
			}
		}
		s := p.classifyExeFn(resolved)
		if cacheable {
			p.classifyCache.put(pi.ExeID, s, classifyTTL)
		}
		return s
	})
}

// preloadEngines loads the fixed-asset engines up front so the first target of
// each kind attaches without paying the collection-load latency. OpenSSL
// engines depend on the detected library version and load on first use.
func (p *Probe) preloadEngines() {
	preloads := []Target{
		{Engine: string(StackGo), Asset: "gotls_kern.o", Hooks: []HookSpec{
			{FuncName: "gotls_mastersecret_register"},
			{FuncName: "gotls_mastersecret_stack"},
		}},
	}
	for _, t := range preloads {
		if _, err := p.ensureEngine(t); err != nil {
			p.log().Debug().Err(err).Str("engine", t.Engine).Msg("monitor: engine preload skipped")
		}
	}
}

// discoverReq asks the run goroutine to discover pid. attempt is 0 for an exec
// event and 1..len(retryBackoff) for a delayed retry.
type discoverReq struct {
	pid     int
	attempt int
}

// retryBackoff is the delay before each retry of an exec'd process in which
// no TLS stack was found yet: the exec event fires before ld.so has mapped
// the shared libraries. Late dlopen() is not covered; --rescan-interval is.
var retryBackoff = []time.Duration{100 * time.Millisecond, 500 * time.Millisecond, 2 * time.Second}

// maxPendingRetries caps scheduled retries so an exec storm cannot create an
// unbounded number of timers.
const maxPendingRetries = 4096

// handleDiscover runs one discovery and schedules a retry when the process is
// alive, passes the filters and has no classified TLS stack yet.
func (p *Probe) handleDiscover(req discoverReq) {
	res := p.discover(req.pid)
	if req.attempt > 0 && res.attached > 0 {
		p.log().Info().Int("pid", req.pid).Int("attempt", req.attempt).
			Msg("monitor: target attached after exec retry")
	}
	if res.resolved && !res.filtered && res.classified == 0 && req.attempt < len(retryBackoff) {
		p.scheduleRetry(discoverReq{pid: req.pid, attempt: req.attempt + 1})
	}
}

// scheduleRetry delivers req to the run goroutine after its backoff. It
// returns false when the pending-retry cap is reached. The timer callback
// gives up once the probe is closed, so Close need not stop timers.
func (p *Probe) scheduleRetry(req discoverReq) bool {
	if req.attempt < 1 || req.attempt > len(retryBackoff) {
		return false
	}
	if p.pendingRetries.Add(1) > maxPendingRetries {
		p.pendingRetries.Add(-1)
		p.log().Debug().Int("pid", req.pid).Msg("monitor: exec retry dropped, too many pending")
		return false
	}
	time.AfterFunc(retryBackoff[req.attempt-1], func() {
		defer p.pendingRetries.Add(-1)
		select {
		case p.execCh <- req:
		case <-p.done:
		}
	})
	return true
}

// purgeGraceScans is how many consecutive rescans an attached file may be
// mapped by no live process before its links are closed. Two absorbs a
// process restarting across one scan.
const purgeGraceScans = 2

// discoverResult summarizes one discovery pass over a process.
type discoverResult struct {
	resolved   bool // /proc/<pid> was readable
	filtered   bool // excluded by --pid
	classified int  // TLS stacks found
	attached   int  // new targets attached
}

// rescan walks every pid in /proc. It records the identity of every file
// mapped by any live process (before filters) and, on periodic rescans with
// --rescan-interval, purges attachments that no live process maps anymore.
func (p *Probe) rescan(initial bool) {
	pids, err := p.fs.listPids()
	if err != nil {
		p.log().Warn().Err(err).Str("proc", p.fs.procRoot).Msg("monitor: cannot scan /proc")
		return
	}
	alive := make(map[fileID]struct{})
	attached := 0
	for _, pid := range pids {
		pi, err := p.fs.resolveProc(pid)
		if err != nil {
			continue
		}
		for _, m := range pi.Maps {
			if !m.ID.IsZero() {
				alive[m.ID] = struct{}{}
			}
		}
		if !pi.ExeID.IsZero() {
			alive[pi.ExeID] = struct{}{}
		}
		attached += p.discoverResolved(pi).attached
	}
	purged := 0
	if !initial && p.config.RescanIntervalSec > 0 {
		purged = p.purgeStale(alive)
	}
	if initial {
		p.log().Info().Int("processes", len(pids)).Int("attached", attached).
			Msg("monitor: initial process scan complete")
		return
	}
	p.log().Debug().Int("processes", len(pids)).Int("attached", attached).Int("purged", purged).
		Msg("monitor: rescan complete")
}

// purgeStale closes attachments no live process maps for purgeGraceScans
// rescans and drops their positive detections so a file reappearing under
// the same identity is re-detected.
func (p *Probe) purgeStale(alive map[fileID]struct{}) int {
	n := 0
	for key, e := range p.engines {
		for _, id := range e.purge(alive, purgeGraceScans) {
			p.detectCache.delete(detectKey(Stack(key.engine), id))
			n++
		}
	}
	return n
}

// discover resolves pid and attaches every TLS stack it uses.
func (p *Probe) discover(pid int) discoverResult {
	if tp := p.config.GetPid(); tp != 0 && uint64(pid) != tp {
		return discoverResult{filtered: true}
	}
	pi, err := p.fs.resolveProc(pid)
	if err != nil {
		return discoverResult{}
	}
	return p.discoverResolved(pi)
}

// discoverResolved applies the filters to pi, then detects and attaches each
// classified stack. Files already attached are only touched.
func (p *Probe) discoverResolved(pi ProcInfo) discoverResult {
	res := discoverResult{resolved: true}
	if tp := p.config.GetPid(); tp != 0 && uint64(pi.Pid) != tp {
		res.filtered = true
		return res
	}
	if pi.exeIDFromStat {
		p.log().Debug().Int("pid", pi.Pid).Str("exe", pi.Exe).Msg("monitor: executable not found in maps, identity from stat")
	}
	stacks := p.classify(pi)
	res.classified = len(stacks)
	for _, st := range stacks {
		src, ok := sourceFor(st, pi)
		if !ok {
			continue
		}
		d, path, err := p.detect(st, src, pi)
		if err != nil {
			p.log().Debug().Err(err).Str("stack", string(st)).Str("comm", pi.Comm).Msg("monitor: detection failed")
			continue
		}
		if d == nil {
			continue
		}
		if p.isAttached(d, src.id) {
			continue
		}
		if path == "" {
			if path, ok = p.resolveForAttach(st, src, pi); !ok {
				continue
			}
		}
		err = p.attachFn(Target{
			Engine:  d.Engine,
			Asset:   d.Asset,
			Version: d.Version,
			Hooks:   d.Hooks,
			Path:    path,
			ID:      src.id,
		})
		if err != nil {
			continue
		}
		res.attached++
	}
	return res
}

// isAttached reports (without loading an engine) whether the detection's
// engine already holds links for id, refreshing its liveness if so.
func (p *Probe) isAttached(d *detection, id fileID) bool {
	e, ok := p.engines[engineKey{engine: d.Engine, asset: d.Asset}]
	if !ok || !e.isAttached(id) {
		return false
	}
	e.touch(id)
	return true
}

// resolveForAttach resolves the attach path for a cached detection.
func (p *Probe) resolveForAttach(st Stack, src stackSource, pi ProcInfo) (string, bool) {
	path, err := p.targetPath(pi, src)
	if err == nil {
		return path, true
	}
	if stderrors.Is(err, errStaleMapping) {
		p.logStale(st, src, pi)
	} else {
		p.log().Debug().Err(err).Str("stack", string(st)).Str("path", src.path).Msg("monitor: attach failed")
	}
	return "", false
}

// Close stops the watcher, joins the worker and releases every attached link.
func (p *Probe) Close() error {
	var errs []error
	p.closeOnce.Do(func() { close(p.done) })
	p.workerWg.Wait()
	if p.watcherMgr != nil {
		_ = p.watcherMgr.Stop(manager.CleanAll)
	}
	for _, e := range p.engines {
		e.close()
	}
	if err := p.BaseProbe.Close(); err != nil {
		errs = append(errs, err)
	}
	return stderrors.Join(errs...)
}

// Events returns the maps used for event collection (engine maps are added
// lazily; the base probe owns the readers).
func (p *Probe) Events() []*ebpf.Map { return nil }

func (p *Probe) getManagerOptions() manager.Options {
	opts := manager.Options{
		DefaultKProbeMaxActive: 512,
		VerifierOptions: ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogSizeStart: 2097152,
			},
		},
		RLimit: &unix.Rlimit{
			Cur: math.MaxUint64,
			Max: math.MaxUint64,
		},
	}

	if p.config.EnableGlobalVar() {
		kv, _ := kernel.HostVersion()
		kernelLess52 := uint64(0)
		if kv < kernel.VersionCode(5, 2, 0) {
			kernelLess52 = 1
		}

		opts.ConstantEditors = []manager.ConstantEditor{
			{Name: "target_pid", Value: p.config.GetPid()},
			{Name: "target_uid", Value: p.config.GetUid()},
			{Name: "less52", Value: kernelLess52},
		}
	}
	return opts
}
