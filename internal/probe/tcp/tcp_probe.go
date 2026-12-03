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

package tcp

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	manager "github.com/gojue/ebpfmanager"
	"github.com/rs/zerolog"
	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/assets"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/factory"
	"github.com/gojue/ecapture/v2/internal/probe/base"
	"github.com/gojue/ecapture/v2/internal/probe/dstfilter"
	pkgebpf "github.com/gojue/ecapture/v2/pkg/util/ebpf"
	"github.com/gojue/ecapture/v2/pkg/util/kernel"
)

// eBPF map names in kern/tcp_kern.c (each within the kernel's 15-character limit).
const (
	mapEvents     = "events"
	mapDstFilter  = "tcp_dst_filter"
	mapLocalPorts = "tcp_local_ports"
	mapLastIO     = "tcp_last_io"
	mapDrops      = "tcp_drops"
	mapSendCtx    = "tcp_send_ctx"
	mapRecvCtx    = "tcp_recv_ctx"
	// mapEventScratch is the per-CPU struct tcp_event the programs build each
	// event in (16 KiB does not fit on the BPF stack).
	mapEventScratch = "tcp_evt_scratch"
)

// Send-side programs in kern/tcp_kern.c.
const (
	secSendEntry = "kprobe/tcp_sendmsg"
	fnSendEntry  = "tcp_sendmsg_entry"
	secSendRet   = "kretprobe/tcp_sendmsg"
	fnSendRet    = "tcp_sendmsg_ret"
	attachSend   = "tcp_sendmsg"
)

// Receive-side programs in kern/tcp_kern.c.
const (
	secRecvEntry = "kprobe/tcp_recvmsg"
	fnRecvEntry  = "tcp_recvmsg_entry"
	secRecvRet   = "kretprobe/tcp_recvmsg"
	fnRecvRet    = "tcp_recvmsg_ret"
	attachRecv   = "tcp_recvmsg"
)

// dropsPollInterval is how often the tcp_drops counter is read.
const dropsPollInterval = time.Second

// Probe captures plaintext TCP payloads with fentry/fexit or kprobes on
// tcp_sendmsg/tcp_recvmsg (hook.go).
type Probe struct {
	*base.BaseProbe
	config     *Config
	bpfManager *manager.Manager
	eventMaps  []*ebpf.Map

	// hook is the route being loaded or attached: HookFexit or HookKprobe (the
	// zero value means kprobe). links are the fexit route's tracing links, which
	// ebpfmanager does not manage; closed by detach.
	hook  string
	links []link.Link

	// dst loads --dst/--dst-host into the tcp_dst_filter map and runs the periodic
	// --dst-host re-resolve (started from Start, after bpfManager.Start succeeds),
	// stopped on Close. Created in Initialize, once the probe logger exists.
	dst *dstfilter.Filter

	// dropsStop stops the tcp_drops poller started by Start; dropsDone is closed
	// when it has exited.
	dropsStop context.CancelFunc
	dropsDone chan struct{}
	dropsOnce sync.Once

	// managerInit is set once InitWithOptions succeeded; ebpfmanager's Stop
	// dereferences the loaded collection, so Close must not call it before.
	managerInit bool
}

// NewProbe creates a new tcp probe.
func NewProbe() (*Probe, error) {
	return &Probe{
		BaseProbe: base.NewBaseProbe(string(factory.ProbeTypeTCP)),
	}, nil
}

// Initialize initializes the probe with the given configuration.
func (p *Probe) Initialize(ctx context.Context, cfg domain.Configuration) error {
	if err := p.BaseProbe.Initialize(ctx, cfg); err != nil {
		return err
	}

	tcpConfig, ok := cfg.(*Config)
	if !ok {
		return errors.NewConfigurationError("invalid config type for tcp probe", nil)
	}
	p.config = tcpConfig
	p.dst = dstfilter.New(*p.Logger().Logger)

	perfReorder, perfReorderLagNs := tcpConfig.GetPerfReorder()
	p.Logger().Info().
		Str("direction", tcpConfig.Direction).
		Strs("dst", tcpConfig.DstFilters).
		Strs("dst-host", tcpConfig.DstHosts).
		Int("local_ports", len(tcpConfig.LocalPorts)).
		Bool("perf_reorder", perfReorder).
		Uint64("perf_reorder_lag_ns", perfReorderLagNs).
		Msg("TCP probe initialized")
	return nil
}

// Start selects the hook route (hook.go), loads and attaches it, and starts the
// event reader. In auto mode a failure to load or attach the fexit route is
// logged and the kprobe route is used instead; --hook fexit makes it fatal.
func (p *Probe) Start(ctx context.Context) error {
	if err := p.BaseProbe.Start(ctx); err != nil {
		return err
	}

	byteBuf, err := p.loadBytecode()
	if err != nil {
		return err
	}

	choice, err := selectHookMode(p.config.Hook, fexitFeatures())
	if err != nil {
		return errors.NewEBPFAttachError("tcp hook selection", err)
	}
	var dst dstState
	if choice.mode == HookFexit {
		dst, err = p.attach(byteBuf, HookFexit)
		if err != nil {
			p.detach()
			if p.config.Hook == HookFexit {
				return err
			}
			p.Logger().Info().Err(err).Msg("tcp module: fexit route failed to load or attach, falling back to kprobe")
			choice = hookChoice{mode: HookKprobe, reason: "fexit route failed: " + err.Error()}
		}
	}
	if choice.mode == HookKprobe {
		// After a fexit failure this reloads the object, so the filter maps are
		// populated again and the "filter added" lines appear twice (expected).
		if dst, err = p.attach(byteBuf, HookKprobe); err != nil {
			return err
		}
	}
	if choice.mode == HookFexit {
		p.Logger().Info().Msg(hookLineFexit)
	} else {
		p.Logger().Info().Msg(hookLineKprobe)
		p.Logger().Info().Msg(kprobeWarning(choice.reason, runtime.NumCPU()))
	}

	if len(dst.hostPorts) > 0 && p.config.DstResolveInterval > 0 {
		p.dst.StartResolveLoop(dst.m, dst.hostPorts, dst.known, p.config.DstResolveInterval)
	}

	dropsMap, found, err := p.bpfManager.GetMap(mapDrops)
	if err != nil || !found {
		return errors.NewEBPFLoadError(mapDrops+" map", fmt.Errorf("found=%v: %w", found, err))
	}
	p.startDropsPoller(dropsMap)

	eventsMap, found, err := p.bpfManager.GetMap(mapEvents)
	if err != nil {
		return errors.Wrap(errors.ErrCodeEBPFMapAccess, "failed to get events map", err)
	}
	if !found {
		return errors.New(errors.ErrCodeEBPFMapAccess, "events map not found in eBPF program")
	}
	p.eventMaps = []*ebpf.Map{eventsMap}
	if err := p.StartPerfEventReader(eventsMap, &tcpEventDecoder{}); err != nil {
		return err
	}

	p.Logger().Info().Msg("TCP probe started successfully")
	return nil
}

// dstState is what the --dst-host re-resolve loop needs from the loaded maps.
type dstState struct {
	m         *ebpf.Map
	hostPorts map[string]uint16
	known     map[dstfilter.Key]bool
}

// attach loads the object for mode, fills the filter maps and attaches. The
// call order follows gotls: the filter maps are populated after InitWithOptions
// (the maps exist) and before anything is attached, because the *_enabled
// constants are baked in at load time and an empty map would drop everything
// that arrives in between. ebpfmanager v0.6.0 has no fentry/fexit support, but
// it loads every program left in the object (excludedFuncs selects them) into
// one collection, with the same maps and .rodata constants, and returns any of
// them from GetProgram; the fexit route attaches those with link.AttachTracing.
// On error the caller calls detach.
func (p *Probe) attach(byteBuf []byte, mode string) (dstState, error) {
	var dst dstState
	p.hook = mode
	if err := p.setupManager(); err != nil {
		return dst, err
	}

	if err := p.bpfManager.InitWithOptions(bytes.NewReader(byteBuf), p.getManagerOptions()); err != nil {
		return dst, errors.NewEBPFLoadError("tcp manager init ("+mode+")", err)
	}
	p.managerInit = true

	if (len(p.config.DstFilters) > 0 || len(p.config.DstHosts) > 0) && p.config.EnableGlobalVar() {
		m, found, err := p.bpfManager.GetMap(mapDstFilter)
		if err != nil || !found {
			return dst, errors.NewEBPFLoadError(mapDstFilter+" map", fmt.Errorf("found=%v: %w", found, err))
		}
		dst.m = m
		dst.hostPorts, dst.known, err = p.dst.Populate(p.Context(), m, p.config.DstFilters, p.config.DstHosts)
		if err != nil {
			return dst, err
		}
	}

	if len(p.config.LocalPorts) > 0 && p.config.EnableGlobalVar() {
		m, found, err := p.bpfManager.GetMap(mapLocalPorts)
		if err != nil || !found {
			return dst, errors.NewEBPFLoadError(mapLocalPorts+" map", fmt.Errorf("found=%v: %w", found, err))
		}
		if err := populateLocalPorts(m, p.config.LocalPorts, func(port uint16) {
			p.Logger().Info().Uint16("port", port).Msg("local port filter added")
		}); err != nil {
			return dst, err
		}
	}

	if err := p.bpfManager.Start(); err != nil {
		return dst, errors.NewEBPFAttachError("tcp manager start", err)
	}

	if mode == HookFexit {
		for _, tp := range tracingProgs(p.config) {
			progs, found, err := p.bpfManager.GetProgram(manager.ProbeIdentificationPair{EbpfFuncName: tp.fn})
			if err != nil || !found || len(progs) == 0 || progs[0] == nil {
				return dst, errors.NewEBPFLoadError(tp.fn, fmt.Errorf("program not loaded (found=%v): %w", found, err))
			}
			l, err := link.AttachTracing(link.TracingOptions{Program: progs[0], AttachType: tp.attach})
			if err != nil {
				return dst, errors.NewEBPFAttachError(tp.fn, err)
			}
			p.links = append(p.links, l)
		}
	}
	return dst, nil
}

// detach closes the tracing links and stops the manager (if loaded), so a
// fallback can load the object again and Close finds nothing attached.
func (p *Probe) detach() {
	for _, l := range p.links {
		if err := l.Close(); err != nil && p.Logger() != nil {
			p.Logger().Warn().Err(err).Msg("Failed to close tracing link")
		}
	}
	p.links = nil
	if p.bpfManager != nil && p.managerInit {
		if err := p.bpfManager.Stop(manager.CleanAll); err != nil && p.Logger() != nil {
			p.Logger().Warn().Err(err).Msg("Failed to stop eBPF manager")
		}
	}
	p.managerInit = false
}

// mapPutter is the part of *ebpf.Map that populateLocalPorts uses.
type mapPutter interface {
	Put(key, value interface{}) error
}

// populateLocalPorts loads --local-port into tcp_local_ports (key: uint16 port in
// host byte order, as the kernel's skc_num; value: 1), calling onAdd (if set)
// after each port. The kernel consults the map only when
// local_port_filter_enabled, which constantEditors sets when ports is non-empty.
func populateLocalPorts(m mapPutter, ports []uint16, onAdd func(uint16)) error {
	for _, port := range ports {
		if err := m.Put(port, uint8(1)); err != nil {
			return errors.NewEBPFLoadError(fmt.Sprintf("%s put %d", mapLocalPorts, port), err)
		}
		if onAdd != nil {
			onAdd(port)
		}
	}
	return nil
}

// Stop stops the probe.
func (p *Probe) Stop(ctx context.Context) error {
	return p.BaseProbe.Stop(ctx)
}

// Close releases the probe's resources.
func (p *Probe) Close() error {
	// Stop the --dst-host re-resolve goroutine (if any) before the eBPF manager and
	// its maps go away, so it cannot race a map Put against map teardown.
	// p.dst is nil only if Initialize never got that far.
	if p.dst != nil {
		p.dst.Stop()
	}
	p.stopDropsPoller()
	if p.Logger() == nil {
		return p.BaseProbe.Close()
	}
	p.detach()
	return p.BaseProbe.Close()
}

// Events returns the eBPF maps used for event collection.
func (p *Probe) Events() []*ebpf.Map {
	return p.eventMaps
}

// setupManager declares the module's maps and, on the kprobe route (p.hook is
// not HookFexit), the probes of the selected direction only (tcp_sendmsg for
// send, tcp_recvmsg for recv, all four for both): on kernels without global
// variables capture_send/capture_recv cannot be set, so attaching only those
// probes is what makes --direction hold there (and a probe that fails to attach
// is fatal on kernels < 5.2). The fexit route declares no probe: its tracing
// programs are attached by attach.
func (p *Probe) setupManager() error {
	kprobes := p.hook != HookFexit
	var probes []*manager.Probe
	if kprobes && p.config.CaptureSend() {
		probes = append(probes,
			&manager.Probe{Section: secSendEntry, EbpfFuncName: fnSendEntry, AttachToFuncName: attachSend},
			&manager.Probe{Section: secSendRet, EbpfFuncName: fnSendRet, AttachToFuncName: attachSend},
		)
	}
	if kprobes && p.config.CaptureRecv() {
		probes = append(probes,
			&manager.Probe{Section: secRecvEntry, EbpfFuncName: fnRecvEntry, AttachToFuncName: attachRecv},
			&manager.Probe{Section: secRecvRet, EbpfFuncName: fnRecvRet, AttachToFuncName: attachRecv},
		)
	}
	p.bpfManager = &manager.Manager{
		Probes: probes,
		Maps: []*manager.Map{
			{Name: mapEvents},
			{Name: mapDstFilter},
			{Name: mapLocalPorts},
			{Name: mapLastIO},
			{Name: mapDrops},
			{Name: mapSendCtx},
			{Name: mapRecvCtx},
			{Name: mapEventScratch},
		},
	}
	return nil
}

// loadBytecode returns the embedded eBPF object for this kernel (CO-RE or not).
func (p *Probe) loadBytecode() ([]byte, error) {
	bpfFileName, err := p.SelectBytecode("bytecode/" + p.config.GetBPFFileName())
	if err != nil {
		return nil, errors.NewEBPFLoadError("tcp bytecode selection", err)
	}
	// kern/tcp_kern.c reads struct sock / struct iov_iter through CO-RE only; its
	// non-CO-RE build has empty programs, which would attach and capture nothing.
	if strings.HasSuffix(bpfFileName, "_noncore.o") {
		return nil, errors.NewEBPFLoadError("tcp bytecode selection",
			fmt.Errorf("the tcp module needs kernel BTF (CO-RE bytecode), got %s", bpfFileName))
	}
	p.Logger().Info().Str("file", bpfFileName).Msg("Loading eBPF bytecode")
	byteBuf, err := assets.Asset(bpfFileName)
	if err != nil {
		return nil, errors.NewEBPFLoadError(bpfFileName, err)
	}
	return byteBuf, nil
}

func boolConst(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// getManagerOptions returns the eBPF manager options, with the filter constants
// computed from the config when the kernel supports global variables.
func (p *Probe) getManagerOptions() manager.Options {
	opts := manager.Options{
		// The other route's programs (hook.go); kretprobe maxactive is not set
		// because ebpfmanager v0.6.0 never passes it on (kprobeWarning).
		ExcludedEbpfFuncs: excludedFuncs(p.hook, p.config),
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

		var cgroupId uint64
		if p.config.GetCGroupPath() != "" {
			var err error
			cgroupId, err = pkgebpf.GetCgroupIdFromPath(p.config.GetCGroupPath())
			if err != nil {
				p.Logger().Warn().Err(err).Str("cgroupPath", p.config.GetCGroupPath()).Msg("failed to get cgroup id, cgroup filtering disabled")
				cgroupId = 0
			}
		}

		opts.ConstantEditors = constantEditors(p.config, cgroupId, kernelLess52)
		if p.config.CaptureRecv() {
			nparams, found := kernelRecvmsgParams()
			arg5 := recvFlagsArg5(nparams, found, uint32(kv))
			p.Logger().Debug().Int("tcp_recvmsg_params", nparams).Bool("btf", found).
				Uint64("recv_flags_arg5", arg5).Msg("tcp_recvmsg flags argument")
			opts.ConstantEditors = append(opts.ConstantEditors,
				manager.ConstantEditor{Name: "recv_flags_arg5", Value: arg5})
		}
	} else {
		// Kernel < 5.2 does not support .rodata global variables, so PID/UID/cgroup filters cannot be applied.
		if p.config.GetPid() != 0 {
			p.Logger().Warn().Uint64("pid", p.config.GetPid()).
				Msg("PID filter is not supported on kernel < 5.2, --pid filter will be ignored")
		}
		if p.config.GetUid() != 0 {
			p.Logger().Warn().Uint64("uid", p.config.GetUid()).
				Msg("UID filter is not supported on kernel < 5.2, --uid filter will be ignored")
		}
		if p.config.GetCGroupPath() != "" {
			p.Logger().Warn().Str("cgroupPath", p.config.GetCGroupPath()).
				Msg("cgroup_path filter is not supported on kernel < 5.2, --cgroup_path filter will be ignored")
		}
		if len(p.config.DstFilters) > 0 {
			p.Logger().Warn().Strs("dst", p.config.DstFilters).
				Msg("dst filter is not supported on kernel < 5.2, --dst filter will be ignored")
		}
		if len(p.config.DstHosts) > 0 {
			p.Logger().Warn().Strs("dst-host", p.config.DstHosts).
				Msg("dst filter is not supported on kernel < 5.2, --dst-host filter will be ignored")
		}
		if len(p.config.LocalPorts) > 0 {
			p.Logger().Warn().Int("local_ports", len(p.config.LocalPorts)).
				Msg("local port filter is not supported on kernel < 5.2, --local-port filter will be ignored")
		}
	}

	return opts
}

// constantEditors returns the .rodata constants for cfg (kernel >= 5.2):
// pid/uid/cgroup filters, the direction switches and the filter-map switches.
// dst_filter_enabled is set only when a dst filter is configured, so an empty
// tcp_dst_filter map never drops traffic.
func constantEditors(cfg *Config, cgroupID, less52 uint64) []manager.ConstantEditor {
	eds := []manager.ConstantEditor{
		{Name: "target_pid", Value: cfg.GetPid()},
		{Name: "target_uid", Value: cfg.GetUid()},
		{Name: "less52", Value: less52},
		{Name: "target_cgroup_id", Value: cgroupID},
		{Name: "capture_send", Value: boolConst(cfg.CaptureSend())},
		{Name: "capture_recv", Value: boolConst(cfg.CaptureRecv())},
		{Name: "local_port_filter_enabled", Value: boolConst(len(cfg.LocalPorts) > 0)},
	}
	if len(cfg.DstFilters)+len(cfg.DstHosts) > 0 {
		eds = append(eds, manager.ConstantEditor{Name: "dst_filter_enabled", Value: uint64(1)})
	}
	return eds
}

// kernelRecvmsgParams returns the parameter count of tcp_recvmsg in the running
// kernel's BTF (found is false when the BTF or the function is unavailable).
func kernelRecvmsgParams() (n int, found bool) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return 0, false
	}
	t, err := spec.AnyTypeByName(attachRecv)
	if err != nil {
		return 0, false
	}
	fn, ok := t.(*btf.Func)
	if !ok {
		return 0, false
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return 0, false
	}
	return len(proto.Params), true
}

// recvFlagsArg5 is the recv_flags_arg5 constant: 1 when tcp_recvmsg's flags are
// its 5th argument, i.e. the pre-5.19 prototype (sk, msg, len, nonblock, flags,
// addr_len); 0 for (sk, msg, len, flags, addr_len) since 5.19 (and for the
// 4-parameter prototype without addr_len seen on 7.2). The kernel's BTF
// prototype decides (it also covers distribution backports); without it, the
// kernel version (kv, KERNEL_VERSION encoding) does.
func recvFlagsArg5(nparams int, found bool, kv uint32) uint64 {
	if found {
		return boolConst(nparams >= 6)
	}
	return boolConst(kernel.Version(kv) < kernel.VersionCode(5, 19, 0))
}

// startDropsPoller reads tcp_drops (payloads the kernel could not emit because
// bpf_perf_event_output failed, i.e. the perf ring was full) every
// dropsPollInterval until stopDropsPoller.
func (p *Probe) startDropsPoller(m *ebpf.Map) {
	ctx, cancel := context.WithCancel(p.Context())
	p.dropsStop = cancel
	p.dropsDone = make(chan struct{})
	d := newDropsPoller(func() (uint64, error) { return sumPerCPU(m) }, *p.Logger().Logger)
	go func() {
		defer close(p.dropsDone)
		t := time.NewTicker(dropsPollInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				d.poll() // report drops from the last interval
				return
			case <-t.C:
				d.poll()
			}
		}
	}()
}

// stopDropsPoller stops the poller (if started) and waits for it to exit, so
// it never reads tcp_drops after the manager has closed the map.
func (p *Probe) stopDropsPoller() {
	p.dropsOnce.Do(func() {
		if p.dropsStop == nil {
			return
		}
		p.dropsStop()
		<-p.dropsDone
	})
}

// sumPerCPU returns the sum of tcp_drops[0] over all CPUs.
func sumPerCPU(m *ebpf.Map) (uint64, error) {
	var vals []uint64
	if err := m.Lookup(uint32(0), &vals); err != nil {
		return 0, err
	}
	var sum uint64
	for _, v := range vals {
		sum += v
	}
	return sum, nil
}

// dropsPoller turns increases of the kernel drop counter into the same warning
// the base perf reader logs when the perf ring overflows ("Perf buffer full,
// samples lost"), which tcap matches on "samples lost" to taint connections.
type dropsPoller struct {
	read func() (uint64, error)
	log  zerolog.Logger
	last uint64
}

func newDropsPoller(read func() (uint64, error), log zerolog.Logger) *dropsPoller {
	return &dropsPoller{read: read, log: log}
}

// poll reads the counter once and logs one warning if it increased.
func (d *dropsPoller) poll() {
	sum, err := d.read()
	if err != nil {
		d.log.Debug().Err(err).Msg("tcp_drops read failed")
		return
	}
	if sum <= d.last {
		return
	}
	lost := sum - d.last
	d.last = sum
	d.log.Warn().
		Uint64("lost_samples", lost).
		Msg("Perf buffer full, samples lost")
}

// tcpEventDecoder implements domain.EventDecoder for the events map.
type tcpEventDecoder struct{}

func (d *tcpEventDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	event := &Event{}
	if err := event.DecodeFromBytes(data); err != nil {
		return nil, err
	}
	return event, nil
}

func (d *tcpEventDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &Event{}, true
}
