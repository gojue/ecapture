// Copyright 2024 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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

package gotls

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	manager "github.com/gojue/ebpfmanager"
	"golang.org/x/sys/unix"

	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
	"github.com/gojue/ecapture/v2/internal/output/decrypt"
	"github.com/gojue/ecapture/v2/internal/output/pcapng"
	"github.com/gojue/ecapture/v2/internal/output/writers"

	pkgebpf "github.com/gojue/ecapture/v2/pkg/util/ebpf"

	"github.com/gojue/ecapture/v2/internal/factory"

	"github.com/gojue/ecapture/v2/assets"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/probe/base"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
	"github.com/gojue/ecapture/v2/internal/probe/dstfilter"
	"github.com/gojue/ecapture/v2/pkg/util/kernel"
)

const (
	GoTlsReadFunc         = "crypto/tls.(*Conn).Read"
	GoTlsWriteFunc        = "crypto/tls.(*Conn).writeRecordLocked"
	GoTlsMasterSecretFunc = "crypto/tls.(*Config).writeKeyLog"
)

// Probe represents the GoTLS probe
type Probe struct {
	*base.BaseProbe
	config           *Config
	bpfManager       *manager.Manager
	eventFuncMaps    map[*ebpf.Map]domain.EventDecoder
	mapNameToDecoder map[string]domain.EventDecoder // Maps configured in setupManager
	eventMaps        []*ebpf.Map
	closer           []io.Closer

	// File handles for different capture modes
	keylogFile *os.File
	pcapFile   *os.File
	PcapFilter string
	ifName     string
	ifIdex     int

	// dst loads --dst/--dst-host into the gotls_dst_filter map and runs the periodic
	// --dst-host re-resolve (started from Start, after bpfManager.Start succeeds),
	// stopped on Close. Created in Initialize, once the probe logger exists.
	dst *dstfilter.Filter
}

// NewProbe creates a new GoTLS probe
func NewProbe() (*Probe, error) {
	return &Probe{
		BaseProbe:        base.NewBaseProbe(string(factory.ProbeTypeGoTLS)),
		eventFuncMaps:    make(map[*ebpf.Map]domain.EventDecoder),
		mapNameToDecoder: make(map[string]domain.EventDecoder),
		closer:           make([]io.Closer, 0),
	}, nil
}

// Initialize initializes the probe with the given configuration
func (p *Probe) Initialize(ctx context.Context, cfg domain.Configuration) error {
	if err := p.BaseProbe.Initialize(ctx, cfg); err != nil {
		return err
	}

	// Type assert to GoTLS-specific config
	gotlsConfig, ok := cfg.(*Config)
	if !ok {
		return errors.NewConfigurationError("invalid config type for gotls probe", nil)
	}
	p.config = gotlsConfig
	p.dst = dstfilter.New(*p.Logger().Logger)

	perfReorder, perfReorderLagNs := gotlsConfig.GetPerfReorder()
	if handlers.IsPcapngText(gotlsConfig.CaptureMode, gotlsConfig.TextSource) || handlers.IsModePcapng(gotlsConfig.CaptureMode) {
		gotlsConfig.LogCaptureInterface(p.Logger())
	}
	p.Logger().Info().
		Str("go_version", gotlsConfig.GoVersion).
		Bool("is_register_abi", gotlsConfig.IsRegisterABI).
		Str("capture_mode", gotlsConfig.CaptureMode).
		Str("text_source", gotlsConfig.TextSource).
		Str("elf_path", gotlsConfig.ElfPath).
		Bool("perf_reorder", perfReorder).
		Uint64("perf_reorder_lag_ns", perfReorderLagNs).
		Msg("GoTLS probe initialized")

	return nil
}

// Start begins the gotls probe operation.
func (p *Probe) Start(ctx context.Context) error {
	if err := p.BaseProbe.Start(ctx); err != nil {
		return err
	}

	// Load eBPF bytecode
	bpfFileName, err := p.BaseProbe.SelectBytecode("bytecode/" + p.config.GetBPFFileName())
	if err != nil {
		return errors.NewEBPFLoadError("gotls bytecode selection", err)
	}
	p.Logger().Info().Str("file", bpfFileName).Msg("Loading eBPF bytecode")

	// Load from assets
	byteBuf, err := assets.Asset(bpfFileName)
	if err != nil {
		return errors.NewEBPFLoadError(bpfFileName, err)
	}

	// Setup eBPF manager
	if err := p.setupManager(); err != nil {
		return err
	}

	// Initialize eBPF manager
	if err := p.bpfManager.InitWithOptions(bytes.NewReader(byteBuf), p.getManagerOptions()); err != nil {
		return errors.NewEBPFLoadError("gotls manager init", err)
	}

	// Populate the dst filter map (static --dst entries, plus a first DNS resolution
	// of any --dst-host names) now: the map exists once InitWithOptions has run, but
	// the probes are not attached yet. dst_filter_enabled is a compile-time constant
	// baked in by getManagerOptions above, so if we attached first (as a prior version
	// of this code did) and only populated the map afterwards, every write arriving
	// during that window -- including up to dstfilter.ResolveTimeout per --dst-host name --
	// would be silently dropped by the in-kernel filter against an still-empty map.
	// dstMap/hostPorts/dstKnown stay nil if filtering is not configured, or is
	// unsupported (no global variables on this kernel).
	var (
		dstMap    *ebpf.Map
		hostPorts map[string]uint16
		dstKnown  map[dstfilter.Key]bool
	)
	if (len(p.config.DstFilters) > 0 || len(p.config.DstHosts) > 0) && p.config.EnableGlobalVar() {
		m, found, err := p.bpfManager.GetMap("gotls_dst_filter")
		if err != nil || !found {
			return errors.NewEBPFLoadError("gotls_dst_filter map", fmt.Errorf("found=%v: %w", found, err))
		}
		dstMap = m
		hostPorts, dstKnown, err = p.dst.Populate(p.Context(), dstMap, p.config.DstFilters, p.config.DstHosts)
		if err != nil {
			return err
		}
	}

	// Start eBPF manager
	if err := p.bpfManager.Start(); err != nil {
		return errors.NewEBPFAttachError("gotls manager start", err)
	}

	// Only now, with probes attached and the map already filled, start the periodic
	// --dst-host re-resolve goroutine. Starting it any earlier risks doing resolve/Put
	// work for a probe that never ends up attached; starting it only after a successful
	// Start means a failed Start before this point never needs to leak-check it.
	if len(hostPorts) > 0 && p.config.DstResolveInterval > 0 {
		p.dst.StartResolveLoop(dstMap, hostPorts, dstKnown, p.config.DstResolveInterval)
	}

	// Retrieve eBPF maps and associate with decoders (configured in setupManager)
	if err := p.retrieveEventMaps(); err != nil {
		return err
	}

	// Start event readers for all configured maps
	for em, decoder := range p.eventFuncMaps {
		if err := p.StartPerfEventReader(em, decoder); err != nil {
			return err
		}
		p.Logger().Debug().
			Str("map", em.String()).
			Msg("Started perf event reader")
	}

	p.Logger().Info().Msg("GoTLS probe started successfully")
	return nil
}

// retrieveEventMaps retrieves eBPF maps from the manager and creates eventFuncMaps.
// The decoder mapping by name (mapNameToDecoder) is already configured in setupManager().
func (p *Probe) retrieveEventMaps() error {
	// Retrieve all maps that were configured in setupManager
	for mapName, decoder := range p.mapNameToDecoder {
		em, found, err := p.bpfManager.GetMap(mapName)
		if err != nil {
			return errors.Wrap(errors.ErrCodeEBPFMapAccess, fmt.Sprintf("failed to get %s map", mapName), err)
		}
		if !found {
			// Some maps might not be found (edge case)
			p.Logger().Warn().Str("map", mapName).Msg("Map not found but was configured")
			continue
		}

		p.Logger().Debug().Str("map", mapName).Str("decoder", fmt.Sprintf("%T", decoder)).Msg("Map found and decoder mapped")
		// Add to eventMaps and map the actual *ebpf.Map to decoder
		p.eventMaps = append(p.eventMaps, em)
		p.eventFuncMaps[em] = decoder
	}
	if len(p.eventFuncMaps) == 0 || len(p.mapNameToDecoder) != len(p.eventFuncMaps) {
		return errors.Wrap(errors.ErrCodeConfiguration, "no event maps found or decoder mapping mismatch", nil)
	}
	p.Logger().Info().
		Int("num_maps", len(p.eventMaps)).
		Int("num_decoders", len(p.eventFuncMaps)).
		Str("capture_mode", p.config.CaptureMode).
		Msg("Event maps retrieved and decoders mapped")

	return nil
}

// Events returns the eBPF maps for event collection.
func (p *Probe) Events() []*ebpf.Map {
	return p.eventMaps
}

// Close closes the probe and releases resources
func (p *Probe) Close() error {
	// Stop the --dst-host re-resolve goroutine (if any) before the eBPF manager and
	// its maps go away, so it cannot race a map Put against map teardown.
	// p.dst is nil only if Initialize never got that far.
	if p.dst != nil {
		p.dst.Stop()
	}

	if p.Logger() == nil {
		return p.BaseProbe.Close()
	}
	// Stop eBPF manager
	if p.bpfManager != nil {
		if err := p.bpfManager.Stop(manager.CleanAll); err != nil {
			p.Logger().Warn().Err(err).Msg("Failed to stop eBPF manager")
		}
	}

	// Close file handles
	for _, closer := range p.closer {
		if err := closer.Close(); err != nil {
			p.Logger().Warn().Err(err).Msg("Failed to close resource")
		}
	}
	p.Logger().Debug().Msg("Calling BaseProbe.Close()")
	err := p.BaseProbe.Close()
	p.Logger().Debug().Msg("GoTLS probe closed")
	return err
}

// GetDecoder implements EventDecoder interface.
func (p *Probe) GetDecoder(em *ebpf.Map) (domain.Event, bool) {
	for i, m := range p.eventMaps {
		if m == em {
			if i == 0 || len(p.eventMaps) == 1 {
				return &GoTLSDataEvent{}, true
			}
			if i == 1 {
				return &MasterSecretEvent{}, true
			}
		}
	}
	return nil, false
}

// setupManager configures the eBPF manager with probes.
func (p *Probe) setupManager() error {
	var gotlsConf = p.config
	elfPath := gotlsConf.ElfPath
	if elfPath == "" {
		// Try to find Go binary in common locations
		// For now, we'll require ElfPath to be set
		return errors.NewConfigurationError("elf_path is required for GoTLS probe", nil)
	}

	var buildInfo = new(strings.Builder)
	for _, setting := range gotlsConf.BuildInfo.Settings {
		if setting.Value == "" {
			continue
		}
		buildInfo.WriteString(" ")
		buildInfo.WriteString(setting.Key)
		buildInfo.WriteString("=")
		buildInfo.WriteString(setting.Value)
	}

	// Determine which uprobes to attach based on ABI
	var writeSection, readSection, masterSecretSection string
	var writeFunc, readFunc, masterSecretFunc string

	if p.config.IsRegisterABI {
		writeSection = "uprobe/gotls_write_register"
		writeFunc = "gotls_write_register"
		readSection = "uprobe/gotls_read_register"
		readFunc = "gotls_read_register"
		masterSecretSection = "uprobe/gotls_mastersecret_register"
		masterSecretFunc = "gotls_mastersecret_register"
	} else {
		writeSection = "uprobe/gotls_write_stack"
		writeFunc = "gotls_write_stack"
		readSection = "uprobe/gotls_read_stack"
		readFunc = "gotls_read_stack"
		masterSecretSection = "uprobe/gotls_mastersecret_stack"
		masterSecretFunc = "gotls_mastersecret_stack"
	}

	p.Logger().Debug().
		Str("capture_mode", p.config.CaptureMode).
		Msg("Setting up eBPF probes")

	var err error
	switch gotlsConf.CaptureMode {
	case handlers.ModeText:
		if p.config.TextSource == handlers.TextSourcePcapng {
			err = p.setupManagerPcapNG(masterSecretSection, masterSecretFunc)
			if err == nil && p.config.PcapFilter != "" {
				ebpfFuncs := []string{base.TcFuncNameIngress, base.TcFuncNameEgress}
				p.bpfManager.InstructionPatchers = pkgebpf.PrepareInsnPatchers(p.bpfManager, ebpfFuncs, p.config.PcapFilter)
			}
		} else {
			err = p.setupManagersText(writeSection, readSection, writeFunc, readFunc)
		}
	case handlers.ModeKeylog, handlers.ModeKey:
		err = p.setupManagersKeyLog(masterSecretSection, masterSecretFunc)
	case handlers.ModePcap, handlers.ModePcapng:
		err = p.setupManagerPcapNG(masterSecretSection, masterSecretFunc)
		if err == nil && p.config.PcapFilter != "" {
			p.Logger().Info().Str("filter", p.config.PcapFilter).Msg("Applying BPF filter to TC probes")
			ebpfFuncs := []string{base.TcFuncNameIngress, base.TcFuncNameEgress}
			p.bpfManager.InstructionPatchers = pkgebpf.PrepareInsnPatchers(p.bpfManager, ebpfFuncs, p.config.PcapFilter)
		}
	}

	return err
}

// getManagerOptions returns eBPF manager options.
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

	// Add constant editors if kernel supports global variables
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

		opts.ConstantEditors = []manager.ConstantEditor{
			{Name: "target_pid", Value: p.config.GetPid()},
			{Name: "target_uid", Value: p.config.GetUid()},
			{Name: "less52", Value: kernelLess52},
			{Name: "target_cgroup_id", Value: cgroupId},
		}
		if len(p.config.DstFilters)+len(p.config.DstHosts) > 0 {
			opts.ConstantEditors = append(opts.ConstantEditors, manager.ConstantEditor{Name: "dst_filter_enabled", Value: uint64(1)})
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
	}

	return opts
}
func (p *Probe) setupManagersKeyLog(keySection, keyFunc string) error {

	keylogAddr := p.config.GetEventCollectorAddr()
	if keylogAddr == "" {
		return fmt.Errorf("keylog mode requires --keylogfile")
	}

	var gotlsConf = p.config

	p.bpfManager = &manager.Manager{
		Probes: []*manager.Probe{
			// gotls master secrets
			{
				Section:          keySection,
				EbpfFuncName:     keyFunc,
				AttachToFuncName: GoTlsMasterSecretFunc,
				BinaryPath:       gotlsConf.ElfPath,
				UID:              "uprobe_gotls_master_secret",
				UAddress:         gotlsConf.GoTlsMasterSecretAddr,
			},
		},

		Maps: []*manager.Map{
			{
				Name: "mastersecret_go_events",
			},
		},
	}

	p.mapNameToDecoder["mastersecret_go_events"] = &masterSecretEventDecoder{}
	p.Logger().Info().Str("Section", keySection).Str("fn", keyFunc).Str("ATFN", GoTlsMasterSecretFunc).Uint64("uaddress", gotlsConf.GoTlsMasterSecretAddr).Send()
	p.Logger().Info().Str("Hook", GoTlsMasterSecretFunc).Str("section", keySection).
		Str("Func", keyFunc).Str("GoTlsMasterSecretAddr", fmt.Sprintf("%X", p.config.GoTlsMasterSecretAddr)).
		Msg("Added master secret probe")

	keylogFileWriter, err := writers.NewWriterFactory().CreateEventSink(writers.EventSinkOptions{
		Address:      keylogAddr,
		Format:       writers.EventFormatKeylog,
		Append:       p.config.GetRuntimeOutput() != nil && p.config.GetRuntimeOutput().AppendArtifacts,
		RotateConfig: writers.NewRotateConfig(p.config.GetEventRotation()),
	})
	if err != nil {
		return fmt.Errorf("failed to create keylog writer: %w", err)
	}

	var eventSinks []domain.CapturedEventSink
	if runtime := p.config.GetRuntimeOutput(); runtime != nil {
		eventSinks = runtime.EventSinks
	}
	nativeSink, err := outputpipeline.NewNativeSink(keylogFileWriter, domain.CaptureFormatKeylog, eventSinks, p.Fail)
	if err != nil {
		_ = keylogFileWriter.Close()
		return fmt.Errorf("create native keylog publisher: %w", err)
	}
	keylogFileWriter = nativeSink
	keylogWriter := writers.NewKeylogWriter(keylogFileWriter)
	keylogHandler := handlers.NewKeylogHandler(keylogWriter)
	if err := p.BaseProbe.Dispatcher().Register(keylogHandler); err != nil {
		_ = keylogWriter.Close()
		return fmt.Errorf("failed to register keylog handler: %w", err)
	}

	return nil
}

func (p *Probe) setupManagerPcapNG(keySection, keyFunc string) error {

	p.ifName = p.config.Ifname
	interf, err := net.InterfaceByName(p.ifName)
	if err != nil {
		return err
	}

	p.ifIdex = interf.Index

	pcapFilter := p.config.PcapFilter
	p.Logger().Info().Str("binrayPath", p.config.ElfPath).Str("IFname", p.ifName).Int("IFindex", p.ifIdex).
		Str("PcapFilter", pcapFilter).Str("hook", GoTlsMasterSecretFunc).
		Str("GoTlsMasterSecretAddr", fmt.Sprintf("%X", p.config.GoTlsMasterSecretAddr)).Send()

	var probes []*manager.Probe
	var maps []*manager.Map

	probes = []*manager.Probe{
		{
			Section:          "classifier/egress",
			EbpfFuncName:     base.TcFuncNameEgress,
			Ifname:           p.ifName,
			NetworkDirection: manager.Egress,
		},
		{
			Section:          "classifier/ingress",
			EbpfFuncName:     base.TcFuncNameIngress,
			Ifname:           p.ifName,
			NetworkDirection: manager.Ingress,
		},
		// --------------------------------------------------

		// gotls master secrets
		{
			Section:          keySection,
			EbpfFuncName:     keyFunc,
			AttachToFuncName: GoTlsMasterSecretFunc,
			BinaryPath:       p.config.ElfPath,
			UID:              "uprobe_gotls_master_secret",
			UAddress:         p.config.GoTlsMasterSecretAddr,
		},
	}

	// Socket send context supplies process ownership; TC context cannot.
	probes = append(probes,
		&manager.Probe{Section: "kprobe/tcp_sendmsg", EbpfFuncName: "tcp_sendmsg", AttachToFuncName: "tcp_sendmsg"},
		&manager.Probe{Section: "kprobe/udp_sendmsg", EbpfFuncName: "udp_sendmsg", AttachToFuncName: "udp_sendmsg"},
		&manager.Probe{Section: "kprobe/udp_send_skb", EbpfFuncName: "trace_udp_send_skb", AttachToFuncName: "udp_send_skb"},
		&manager.Probe{Section: "kprobe/udp_v6_send_skb", EbpfFuncName: "trace_udp_v6_send_skb", AttachToFuncName: "udp_v6_send_skb"},
	)

	maps = []*manager.Map{
		{
			Name: "mastersecret_go_events",
		},
		{
			Name: "skb_events",
		},
	}

	// Add TC-related maps for network packet capture
	p.mapNameToDecoder["skb_events"] = &packetEventDecoder{}
	p.mapNameToDecoder["mastersecret_go_events"] = &masterSecretEventDecoder{}

	keylogFile := p.config.GetKeylogFile()
	if keylogFile != "" {
		keylogFileWriter, err := writers.NewWriterFactory().CreateEventSink(writers.EventSinkOptions{
			Address: keylogFile,
			Format:  writers.EventFormatKeylog,
			Append:  p.config.GetRuntimeOutput() != nil && p.config.GetRuntimeOutput().AppendArtifacts,
		})
		if err != nil {
			return fmt.Errorf("failed to create standalone keylog sink: %w", err)
		}
		keylogWriter := writers.NewKeylogWriter(keylogFileWriter)
		keylogHandler := handlers.NewKeylogHandler(keylogWriter)
		if err := p.BaseProbe.Dispatcher().Register(keylogHandler); err != nil {
			_ = keylogWriter.Close()
			return fmt.Errorf("failed to register keylog handler: %w", err)
		}
		// Note: keylogWriter will be closed through keylogHandler.Close() when dispatcher closes
		// Don't add it to p.closer to avoid double-close
		p.Logger().Info().Str("keylog_file", keylogFile).Msg("Keylog handler registered for pcapng mode")
	}

	pcapAddr := p.config.GetEventCollectorAddr()
	if handlers.IsPcapngText(p.config.CaptureMode, p.config.TextSource) {
		var eventSinks []domain.CapturedEventSink
		var suppressDefaultText bool
		if runtime := p.config.GetRuntimeOutput(); runtime != nil {
			eventSinks = runtime.EventSinks
			suppressDefaultText = runtime.SuppressDefaultText
		}
		if err := decrypt.Register(p.Context(), p.Fail, p.Dispatcher(), p.config.Ifname, p.config.PcapFilter, p.Logger(), pcapAddr, p.config.PcapFile, writers.NewRotateConfig(p.config.GetEventRotation()), eventSinks, suppressDefaultText, p.config.DecryptOptions(), p.config.GetRuntimeOutput() != nil && p.config.GetRuntimeOutput().AppendArtifacts); err != nil {
			return err
		}
		p.bpfManager = &manager.Manager{Probes: probes, Maps: maps}
		return nil
	}
	if pcapAddr == "" {
		return fmt.Errorf("pcapng mode requires --pcapfile")
	}

	pcapSink, err := writers.NewWriterFactory().CreateEventSink(writers.EventSinkOptions{
		Address:      pcapAddr,
		Format:       writers.EventFormatPcapng,
		Append:       p.config.GetRuntimeOutput() != nil && p.config.GetRuntimeOutput().AppendArtifacts,
		RotateConfig: writers.NewRotateConfig(p.config.GetEventRotation()),
	})
	if err != nil {
		return fmt.Errorf("failed to create pcapng sink: %w", err)
	}
	var eventSinks []domain.CapturedEventSink
	var observers []domain.PcapngObserver
	if runtime := p.config.GetRuntimeOutput(); runtime != nil {
		eventSinks = runtime.EventSinks
		observers = runtime.PcapngObservers
	}
	nativeSink, err := outputpipeline.NewNativeSink(pcapSink, domain.CaptureFormatPcapng, eventSinks, p.Fail)
	if err != nil {
		_ = pcapSink.Close()
		return fmt.Errorf("create native pcapng publisher: %w", err)
	}
	pcapSink = nativeSink

	pcapHandler, err := handlers.NewPcapngHandler(pcapSink, p.config.Ifname, p.config.PcapFilter, p.Logger(), observers...)
	if err != nil {
		_ = pcapSink.Close()
		return fmt.Errorf("failed to create pcapng handler: %w", err)
	}

	if err := p.BaseProbe.Dispatcher().Register(pcapHandler); err != nil {
		_ = pcapHandler.Close()
		_ = pcapSink.Close()
		return fmt.Errorf("failed to register pcapng handler: %w", err)
	}
	// pcapSink will be closed through pcapHandler.Close() when the dispatcher closes.
	// Do not add it to p.closer to avoid double-close.

	keylogAdapter := pcapng.NewKeylogAdapter(pcapHandler.Session(), observers...)
	pcapKeylogHandler := handlers.NewKeylogHandler(keylogAdapter)
	if err := p.BaseProbe.Dispatcher().Register(pcapKeylogHandler); err != nil {
		_ = pcapHandler.Close()
		_ = pcapSink.Close()
		return fmt.Errorf("failed to register pcapng keylog handler: %w", err)
	}
	// keylogAdapter borrows the session and does not own either it or pcapSink.
	p.Logger().Info().Str("pcap_sink", pcapSink.Name()).Msg("Pcapng handler registered")
	p.Logger().Debug().
		Str("ifname", p.config.Ifname).
		Msg("Added TC probes, SSL probes, and master secret probe for pcap mode")
	p.bpfManager = &manager.Manager{
		Probes: probes,
		Maps:   maps,
	}
	return nil
}

func (p *Probe) setupManagersText(sec, readSec, fn, readFn string) error {
	p.bpfManager = &manager.Manager{
		Probes: []*manager.Probe{
			{
				Section:          sec,
				EbpfFuncName:     fn,
				AttachToFuncName: GoTlsWriteFunc,
				BinaryPath:       p.config.ElfPath,
				UAddress:         p.config.GoTlsWriteAddr,
			},
		},
		Maps: []*manager.Map{
			{
				Name: "events",
			},
		},
	}
	p.mapNameToDecoder["events"] = &tlsDataEventDecoder{probe: p}

	if p.config.WriteOnly {
		p.Logger().Info().Msg("write-only: crypto/tls Read probes not attached")
		return nil
	}

	readOffsets := p.config.ReadTlsAddrs
	//p.bpfManager.Probes = []*manager.Probe{}
	p.Logger().Info().Str("write_section", sec).
		Str("read_section", readSec).Str("function", readFn).
		Str("offsets", fmt.Sprintf("%v", readOffsets)).Msg("golang uretprobe added.")
	for _, v := range readOffsets {
		var uid = fmt.Sprintf("%s_%X", readFn, v)
		p.bpfManager.Probes = append(p.bpfManager.Probes, &manager.Probe{
			Section:          readSec,
			EbpfFuncName:     readFn,
			AttachToFuncName: GoTlsReadFunc,
			BinaryPath:       p.config.ElfPath,
			UAddress:         uint64(v),
			UID:              uid,
		})
	}

	return nil
}

func (p *Probe) DecodeFun(em *ebpf.Map) (domain.EventDecoder, bool) {
	fun, found := p.eventFuncMaps[em]
	return fun, found
}

// tlsDataEventDecoder implements domain.EventDecoder for TLS data events
type tlsDataEventDecoder struct {
	probe *Probe
}

func (d *tlsDataEventDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	event := &GoTLSDataEvent{}
	if err := event.DecodeFromBytes(data); err != nil {
		return nil, err
	}
	return event, nil
}

func (d *tlsDataEventDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &GoTLSDataEvent{}, true
}

// masterSecretEventDecoder implements domain.EventDecoder for master secret events
type masterSecretEventDecoder struct {
	//probe *Probe
}

func (d *masterSecretEventDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	event := &MasterSecretEvent{}
	if err := event.DecodeFromBytes(data); err != nil {
		return nil, err
	}

	// Event will be dispatched to registered handlers:
	// - KeylogHandler: writes master secret to keylog file
	// - MasterSecretInfoHandler: prints summary to stdout
	return event, nil
}

func (d *masterSecretEventDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &MasterSecretEvent{}, true
}

// packetEventDecoder implements domain.EventDecoder for packet events
type packetEventDecoder struct{}

func (d *packetEventDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	event := &PacketEvent{}
	if err := event.DecodeFromBytes(data); err != nil {
		return nil, err
	}
	if err := event.Validate(); err != nil {
		return nil, err
	}
	return event, nil
}

func (d *packetEventDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &PacketEvent{}, true
}
