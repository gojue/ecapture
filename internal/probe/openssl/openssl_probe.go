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

package openssl

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	manager "github.com/gojue/ebpfmanager"
	"golang.org/x/sys/unix"

	pkgebpf "github.com/gojue/ecapture/v2/pkg/util/ebpf"

	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
	"github.com/gojue/ecapture/v2/internal/output/decrypt"
	"github.com/gojue/ecapture/v2/internal/output/pcapng"
	"github.com/gojue/ecapture/v2/internal/output/writers"

	"github.com/gojue/ecapture/v2/internal/factory"

	"github.com/gojue/ecapture/v2/assets"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/probe/base"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
	"github.com/gojue/ecapture/v2/pkg/util/kernel"
)

// loadedManager is the eBPF manager of one asset. Libraries that share an
// asset share one manager.
type loadedManager struct {
	asset string
	mgr   *manager.Manager
	// capturesPackets marks the single manager that carries the TC
	// classifiers in pcapng capture.
	capturesPackets bool
	// initAttempted is set once Start begins initializing the manager; Close
	// stops only such managers.
	initAttempted bool
}

// Probe implements the OpenSSL TLS tracing probe.
// Supports Text mode, Keylog mode, and Pcap mode.
type Probe struct {
	*base.BaseProbe
	config           *Config
	managers         []*loadedManager
	eventFuncMaps    map[*ebpf.Map]domain.EventDecoder
	mapNameToDecoder map[string]domain.EventDecoder // Maps configured in setupManager
	eventMaps        []*ebpf.Map
	output           io.Writer
	closer           []io.Closer
	connections      connectionCache

	sslBpfFile      string
	isBoringSSL     bool
	masterHookFuncs []string
}

// NewProbe creates a new OpenSSL probe instance.
func NewProbe() (*Probe, error) {
	return &Probe{
		BaseProbe:        base.NewBaseProbe(string(factory.ProbeTypeOpenSSL)),
		eventFuncMaps:    make(map[*ebpf.Map]domain.EventDecoder),
		mapNameToDecoder: make(map[string]domain.EventDecoder),
		closer:           make([]io.Closer, 0),
	}, nil
}

// Initialize sets up the probe with configuration and dispatcher.
func (p *Probe) Initialize(ctx context.Context, cfg domain.Configuration) error {
	if err := p.BaseProbe.Initialize(ctx, cfg); err != nil {
		return err
	}

	// Type assert to OpenSSL-specific config
	opensslConfig, ok := cfg.(*Config)
	if !ok {
		return errors.NewConfigurationError("invalid config type for openssl probe", nil)
	}
	p.config = opensslConfig

	// Validate that the detected version is supported
	if !p.config.IsSupportedVersion() {
		return errors.New(errors.ErrCodeConfiguration,
			fmt.Sprintf("unsupported OpenSSL version: %s", p.config.SslVersion))
	}

	// Log initialization
	if handlers.IsPcapngText(opensslConfig.CaptureMode, opensslConfig.TextSource) || handlers.IsModePcapng(opensslConfig.CaptureMode) {
		opensslConfig.LogCaptureInterface(p.Logger())
	}
	if opensslConfig.multipleLibraries() {
		p.Logger().Info().
			Strs("openssl_paths", opensslConfig.OpensslPaths).
			Str("capture_mode", opensslConfig.CaptureMode).
			Str("text_source", opensslConfig.TextSource).
			Msg("OpenSSL probe initialized")
		return nil
	}
	p.Logger().Info().
		Str("openssl_path", opensslConfig.OpensslPath).
		Str("ssl_version", opensslConfig.SslVersion).
		Bool("is_boringssl", opensslConfig.IsBoringSSL).
		Str("capture_mode", opensslConfig.CaptureMode).
		Str("text_source", opensslConfig.TextSource).
		Msg("OpenSSL probe initialized")

	return nil
}

// Start begins the OpenSSL probe operation.
func (p *Probe) Start(ctx context.Context) error {
	if err := p.BaseProbe.Start(ctx); err != nil {
		return err
	}

	for _, lib := range p.config.libraries() {
		sslVersion := strings.ToLower(lib.SslVersion)
		event := p.Logger().Info().Fields(p.libraryLogFields(lib)).Bool("BoringSSL", lib.IsBoringSSL).Str("sslVersion", sslVersion).Str("SslBpfFile", lib.SslBpfFile)
		if p.config.IsAndroid {
			event = event.Str("Android", p.config.AndroidVer)
		}
		event.Msg("OpenSSL probe started")
	}

	// Libraries that share an eBPF asset share one manager.
	groups := groupLibrariesByAsset(p.config.libraries())
	if len(groups) == 0 {
		return errors.NewConfigurationError("no OpenSSL library to attach", nil)
	}

	// Load the eBPF bytecode of every asset before any output is created
	bytecode := make(map[string]assetBytecode, len(groups))
	for _, group := range groups {
		loaded, err := p.loadBytecode(group.asset)
		if err != nil {
			return err
		}
		bytecode[group.asset] = loaded
	}

	// Setup eBPF managers
	if err := p.setupManager(groups); err != nil {
		return err
	}

	// Initialize and start every manager before any reader exists. On
	// failure the caller's Close stops the managers already initialized.
	for _, lm := range p.managers {
		if err := p.startManager(lm, bytecode[lm.asset]); err != nil {
			return err
		}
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

	p.Logger().Info().Msg("OpenSSL probe started successfully")
	return nil
}

// assetBytecode is the selected bytecode of one library asset.
type assetBytecode struct {
	name string
	buf  []byte
}

// loadBytecode selects and loads the bytecode of one library asset.
func (p *Probe) loadBytecode(asset string) (assetBytecode, error) {
	// Load eBPF bytecode
	bpfFileName, err := p.BaseProbe.SelectBytecode("bytecode/" + asset)
	if err != nil {
		return assetBytecode{}, errors.NewEBPFLoadError("openssl bytecode selection", err)
	}

	// getSslBpfFile
	p.Logger().Info().Str("file", bpfFileName).Msg("Loading eBPF bytecode")

	// Load from assets
	byteBuf, err := assets.Asset(bpfFileName)
	if err != nil {
		return assetBytecode{}, errors.NewEBPFLoadError(bpfFileName, err)
	}
	return assetBytecode{name: bpfFileName, buf: byteBuf}, nil
}

// startManager initializes and starts one manager.
func (p *Probe) startManager(lm *loadedManager, bytecode assetBytecode) error {
	// Initialize eBPF manager
	opts, err := p.getManagerOptions(bytecode.name)
	if err != nil {
		return errors.NewEBPFLoadError("openssl CO-RE target BTF", err)
	}
	lm.initAttempted = true
	if err := lm.mgr.InitWithOptions(bytes.NewReader(bytecode.buf), opts); err != nil {
		return errors.NewEBPFLoadError("openssl manager init", err)
	}

	// Start eBPF manager
	if err := lm.mgr.Start(); err != nil {
		return errors.NewEBPFAttachError("openssl manager start", err)
	}
	return nil
}

// retrieveEventMaps retrieves eBPF maps from every manager and creates eventFuncMaps.
// The decoder mapping by name (mapNameToDecoder) is already configured in setupManager().
func (p *Probe) retrieveEventMaps() error {
	// Retrieve the maps each manager declares that have a decoder
	for _, lm := range p.managers {
		for _, m := range lm.mgr.Maps {
			mapName := m.Name
			decoder, ok := p.mapNameToDecoder[mapName]
			if !ok {
				continue
			}
			em, found, err := lm.mgr.GetMap(mapName)
			if err != nil {
				return errors.Wrap(errors.ErrCodeEBPFMapAccess, fmt.Sprintf("failed to get %s map", mapName), err)
			}
			if !found {
				// Some maps might not be found (edge case)
				p.Logger().Warn().Str("map", mapName).Msg("Map not found but was configured")
				continue
			}

			// Add to eventMaps and map the actual *ebpf.Map to decoder
			p.eventMaps = append(p.eventMaps, em)
			p.eventFuncMaps[em] = decoder
		}
	}

	p.Logger().Info().
		Int("num_maps", len(p.eventMaps)).
		Int("num_decoders", len(p.eventFuncMaps)).
		Str("capture_mode", p.config.CaptureMode).
		Msg("Event maps retrieved and decoders mapped")

	return nil
}

// Stop gracefully stops the probe.
func (p *Probe) Stop(ctx context.Context) error {
	// Stop event readers are handled by BaseProbe
	return p.BaseProbe.Stop(ctx)
}

// Events returns the eBPF maps for event collection.
func (p *Probe) Events() []*ebpf.Map {
	if p.eventMaps == nil {
		return []*ebpf.Map{}
	}
	return p.eventMaps
}

// Close releases all probe resources.
func (p *Probe) Close() error {
	if p.Logger() == nil {
		return p.BaseProbe.Close()
	}
	p.Logger().Debug().Msg("Closing OpenSSL probe")

	// Stop every eBPF manager that Start tried to initialize, including the
	// started managers of a partially failed Start.
	for _, lm := range p.managers {
		if !lm.initAttempted {
			continue
		}
		p.Logger().Debug().Str("asset", lm.asset).Msg("Stopping eBPF manager")
		if err := lm.mgr.Stop(manager.CleanAll); err != nil {
			p.Logger().Warn().Err(err).Msg("Failed to stop eBPF manager")
		}
		p.Logger().Debug().Msg("eBPF manager stopped")
	}
	for _, closer := range p.closer {
		if err := closer.Close(); err != nil {
			p.Logger().Warn().Err(err).Msg("Failed to close resource")
		}
	}
	p.Logger().Debug().Msg("Calling BaseProbe.Close()")
	err := p.BaseProbe.Close()
	p.Logger().Debug().Msg("OpenSSL probe closed")
	return err
}

// SetOutput sets the output writer for the probe (for testing purposes).
func (p *Probe) SetOutput(w io.Writer) {
	p.output = w
}

// libraryLogFields returns the fields that identify a library in per-library
// log lines. It is empty with a single library, whose log lines are unchanged.
func (p *Probe) libraryLogFields(lib LibraryInfo) map[string]any {
	if p.config.multipleLibraries() {
		return map[string]any{"library": lib.Path}
	}
	return nil
}

// libraryProbeUIDs makes the probe UIDs of the library at index unique within
// a manager shared by several libraries. The first library keeps the
// historical UIDs.
func libraryProbeUIDs(probes []*manager.Probe, index int) []*manager.Probe {
	if index == 0 {
		return probes
	}
	for _, probe := range probes {
		uid := probe.UID
		if uid == "" {
			uid = probe.EbpfFuncName
		}
		probe.UID = fmt.Sprintf("%s_lib%d", uid, index)
	}
	return probes
}

// textLibraryProbes returns the SSL_read/SSL_write/SSL_set_fd probes of one
// library.
func textLibraryProbes(opensslPath string) []*manager.Probe {
	return []*manager.Probe{
		{
			Section:          "uprobe/SSL_write",
			EbpfFuncName:     "probe_entry_SSL_write",
			AttachToFuncName: "SSL_write",
			BinaryPath:       opensslPath,
		},
		{
			Section:          "uretprobe/SSL_write",
			EbpfFuncName:     "probe_ret_SSL_write",
			AttachToFuncName: "SSL_write",
			BinaryPath:       opensslPath,
		},
		{
			Section:          "uprobe/SSL_read",
			EbpfFuncName:     "probe_entry_SSL_read",
			AttachToFuncName: "SSL_read",
			BinaryPath:       opensslPath,
		},
		{
			Section:          "uretprobe/SSL_read",
			EbpfFuncName:     "probe_ret_SSL_read",
			AttachToFuncName: "SSL_read",
			BinaryPath:       opensslPath,
		},

		// ------------------- SSL_set_fd hook-------------------------------------
		{
			Section:          "uprobe/SSL_set_fd",
			EbpfFuncName:     "probe_SSL_set_fd",
			AttachToFuncName: "SSL_set_fd",
			BinaryPath:       opensslPath,
			UID:              "uprobe_ssl_set_fd",
		},
		{
			Section:          "uprobe/SSL_set_rfd",
			EbpfFuncName:     "probe_SSL_set_fd",
			AttachToFuncName: "SSL_set_rfd",
			BinaryPath:       opensslPath,
			UID:              "uprobe_ssl_set_rfd",
		},
		{
			Section:          "uprobe/SSL_set_wfd",
			EbpfFuncName:     "probe_SSL_set_fd",
			AttachToFuncName: "SSL_set_wfd",
			BinaryPath:       opensslPath,
			UID:              "uprobe_ssl_set_wfd",
		},
	}
}

// connectTrackingProbes returns the connect/accept tracking kprobes. They are
// process-wide, so they are attached once, to the first manager.
func connectTrackingProbes() []*manager.Probe {
	return []*manager.Probe{
		{
			Section:          "kprobe/sys_connect",
			EbpfFuncName:     "probe_connect",
			AttachToFuncName: "__sys_connect",
			UID:              "kprobe_sys_connect",
		},
		{
			Section:          "kprobe/inet_stream_connect",
			EbpfFuncName:     "probe_inet_stream_connect",
			AttachToFuncName: "inet_stream_connect",
			UID:              "kprobe_sys_inet_stream_connect",
		},
		{
			Section:          "kretprobe/sys_connect",
			EbpfFuncName:     "retprobe_connect",
			AttachToFuncName: "__sys_connect",
			UID:              "kretprobe_sys_connect",
		},
		{
			Section:          "kprobe/sys_connect",
			EbpfFuncName:     "probe_connect",
			AttachToFuncName: "__sys_accept4",
			UID:              "kprobe_sys_accept4",
		},
		{
			Section:          "kprobe/inet_accept",
			EbpfFuncName:     "probe_inet_accept",
			AttachToFuncName: "inet_accept",
			UID:              "kprobe_inet_accept",
		},
		{
			Section:          "kretprobe/__sys_accept4",
			EbpfFuncName:     "retprobe_accept4",
			AttachToFuncName: "__sys_accept4",
			UID:              "kretprobe_sys_accept4",
		},
		{
			Section:          "kprobe/tcp_v4_destroy_sock",
			EbpfFuncName:     "probe_tcp_v4_destroy_sock",
			AttachToFuncName: "tcp_v4_destroy_sock",
			UID:              "kprobe_tcp_v4_destroy_sock",
		},
	}
}

func (p *Probe) setupManagerText(groups []libraryGroup) error {
	// Base TLS events map (used by all modes for SSL_read/SSL_write data)
	p.mapNameToDecoder["tls_events"] = &tlsEventDecoder{probe: p}
	p.mapNameToDecoder["connect_events"] = &connectDecoder{probe: p}

	managers := make([]*loadedManager, 0, len(groups))
	for gi, group := range groups {
		var probes []*manager.Probe
		maps := []*manager.Map{{Name: "tls_events"}}
		// TEXT mode: Only SSL_read/SSL_write probes for data capture
		for li, lib := range group.libraries {
			if lib.Path == "" {
				return errors.NewConfigurationError("openssl_path is required for OpenSSL probe", nil)
			}
			probes = append(probes, libraryProbeUIDs(textLibraryProbes(lib.Path), li)...)
		}
		if gi == 0 {
			maps = append(maps, &manager.Map{Name: "connect_events"})
			probes = append(probes, connectTrackingProbes()...)
		}
		managers = append(managers, &loadedManager{
			asset: group.asset,
			mgr:   &manager.Manager{Probes: probes, Maps: maps},
		})
	}
	p.managers = append(p.managers, managers...)
	return nil
}

// masterSecretProbes returns the master secret extraction probes of one
// library and whether they need the bssl_do_handshake_map map.
func (p *Probe) masterSecretProbes(lib LibraryInfo) ([]*manager.Probe, bool) {
	opensslPath := lib.Path
	var probes []*manager.Probe
	if lib.IsBoringSSL && lib.BoringSSLKeylogAddr != 0 {
		probes = append(probes, &manager.Probe{
			Section:          "uprobe/bssl_keylog",
			EbpfFuncName:     "uprobe_bssl_keylog",
			AttachToFuncName: "ssl_log_secret",
			BinaryPath:       opensslPath,
			UID:              "uprobe_bssl_keylog",
			UAddress:         lib.BoringSSLKeylogAddr,
		})
		return probes, false
	}
	if lib.IsBoringSSL {
		if lib.boringSSLKeylogErr != "" {
			p.Logger().Warn().Fields(p.libraryLogFields(lib)).Str("reason", lib.boringSSLKeylogErr).
				Msg("BoringSSL ssl_log_secret unavailable; falling back to SSL_do_handshake")
		}
		for _, masterFunc := range lib.MasterHookFuncs {
			probes = append(probes, &manager.Probe{
				Section:          "uprobe/bssl_do_handshake",
				EbpfFuncName:     "uprobe_bssl_do_handshake",
				AttachToFuncName: masterFunc,
				BinaryPath:       opensslPath,
				UID:              fmt.Sprintf("uprobe_bssl_hs_%s", masterFunc),
			})
			probes = append(probes, &manager.Probe{
				Section:          "uretprobe/bssl_do_handshake",
				EbpfFuncName:     "uretprobe_bssl_do_handshake",
				AttachToFuncName: masterFunc,
				BinaryPath:       opensslPath,
				UID:              fmt.Sprintf("uretprobe_bssl_hs_%s", masterFunc),
			})
		}
		return probes, true
	}
	for _, masterFunc := range lib.MasterHookFuncs {
		probes = append(probes, &manager.Probe{
			Section:          "uprobe/SSL_write_key",
			EbpfFuncName:     "probe_ssl_master_key",
			AttachToFuncName: masterFunc,
			BinaryPath:       opensslPath,
			UID:              fmt.Sprintf("uprobe_smk_%s", masterFunc),
		})
	}
	return probes, false
}

// masterSecretManagers builds one manager per asset group carrying the master
// secret extraction probes of its libraries. extraProbes and extraMaps are
// added to the first manager only.
func (p *Probe) masterSecretManagers(groups []libraryGroup, mode string, extraProbes []*manager.Probe, extraMaps []*manager.Map) []*loadedManager {
	managers := make([]*loadedManager, 0, len(groups))
	for gi, group := range groups {
		// Master secret events map
		maps := []*manager.Map{{Name: "mastersecret_events"}}
		var probes []*manager.Probe
		if gi == 0 {
			probes = append(probes, extraProbes...)
			maps = append(maps, extraMaps...)
		}
		needsHandshakeMap := false
		for li, lib := range group.libraries {
			// Add master secret extraction probes based on OpenSSL version
			p.Logger().Info().Fields(p.libraryLogFields(lib)).Strs("keylog_hook_funcs", lib.MasterHookFuncs).
				Msg("Configuring master secret extraction probes for " + mode + " mode")
			libProbes, needsMap := p.masterSecretProbes(lib)
			probes = append(probes, libraryProbeUIDs(libProbes, li)...)
			needsHandshakeMap = needsHandshakeMap || needsMap
		}
		if needsHandshakeMap {
			maps = append(maps, &manager.Map{Name: "bssl_do_handshake_map"})
		}
		managers = append(managers, &loadedManager{
			asset:           group.asset,
			mgr:             &manager.Manager{Probes: probes, Maps: maps},
			capturesPackets: gi == 0 && len(extraProbes) > 0,
		})
	}
	return managers
}

func (p *Probe) setupManagerPcapNG(groups []libraryGroup) error {
	var probes []*manager.Probe
	var maps []*manager.Map
	// PCAP mode: TC probes for network capture + master secret probe
	// Validate network interface is configured
	if p.config.Ifname == "" {
		return errors.NewConfigurationError("ifname is required for pcap mode", nil)
	}
	p.mapNameToDecoder["mastersecret_events"] = &masterSecretEventDecoder{}

	// Packet capture is library-independent: the TC classifiers, the socket
	// send kprobes that attribute packets to processes, and their maps are
	// attached once, with the first manager. Every manager carries the
	// master secret probes of its own libraries, and all of them feed the
	// handlers registered below.

	// Add TC (Traffic Control) classifier probes for packet capture
	// Ingress: packets coming into the network interface
	probes = append(probes,
		&manager.Probe{
			Section:          "classifier",
			EbpfFuncName:     base.TcFuncNameIngress,
			Ifname:           p.config.Ifname,
			NetworkDirection: manager.Ingress,
		},
	)

	// Egress: packets going out of the network interface
	probes = append(probes,
		&manager.Probe{
			Section:          "classifier",
			EbpfFuncName:     base.TcFuncNameEgress,
			Ifname:           p.config.Ifname,
			NetworkDirection: manager.Egress,
		},
	)

	// Socket send context supplies process ownership; TC context cannot.
	probes = append(probes,
		&manager.Probe{Section: "kprobe/tcp_sendmsg", EbpfFuncName: "tcp_sendmsg", AttachToFuncName: "tcp_sendmsg"},
		&manager.Probe{Section: "kprobe/udp_sendmsg", EbpfFuncName: "udp_sendmsg", AttachToFuncName: "udp_sendmsg"},
		&manager.Probe{Section: "kprobe/udp_send_skb", EbpfFuncName: "trace_udp_send_skb", AttachToFuncName: "udp_send_skb"},
		&manager.Probe{Section: "kprobe/udp_v6_send_skb", EbpfFuncName: "trace_udp_v6_send_skb", AttachToFuncName: "udp_v6_send_skb"},
	)

	// Add TC-related maps for network packet capture
	maps = append(maps, &manager.Map{Name: "skb_events"})
	p.mapNameToDecoder["skb_events"] = &packetEventDecoder{}

	// These maps don't need decoders (used internally by eBPF)
	maps = append(maps, &manager.Map{Name: "skb_data_buffer_heap"})
	maps = append(maps, &manager.Map{Name: "network_map"})

	p.Logger().Info().Str("ifname", p.config.Ifname).Int("decoder", len(p.mapNameToDecoder)).Msg("Configuring TC probes for network capture in pcapng mode")

	// Add master secret extraction
	managers := p.masterSecretManagers(groups, "pcapNG", probes, maps)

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
		p.managers = append(p.managers, managers...)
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
	p.managers = append(p.managers, managers...)
	return nil
}

func (p *Probe) setupManagerKeyLog(groups []libraryGroup) error {

	keylogAddr := p.config.GetEventCollectorAddr()
	if keylogAddr == "" {
		return fmt.Errorf("keylog mode requires --keylogfile")
	}

	// KEYLOG mode: Master secret extraction probes, one manager per asset
	p.mapNameToDecoder["mastersecret_events"] = &masterSecretEventDecoder{}
	managers := p.masterSecretManagers(groups, "KeyLog", nil, nil)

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
	// Note: keylogWriter will be closed through keylogHandler.Close() when dispatcher closes
	// Don't add it to p.closer to avoid double-close
	p.Logger().Info().Str("keylog_sink", keylogFileWriter.Name()).Msg("Keylog handler registered")

	p.managers = append(p.managers, managers...)
	return nil
}

// setupManager configures one eBPF manager per library asset with probes and
// maps. This method also configures decoder mappings by map name
// (mapNameToDecoder). The actual *ebpf.Map to decoder mapping
// (eventFuncMaps) is created in retrieveEventMaps().
func (p *Probe) setupManager(groups []libraryGroup) error {
	var err error
	// Mode-specific probe and map setup
	switch p.config.CaptureMode {
	case handlers.ModeText:
		if p.config.TextSource == handlers.TextSourcePcapng {
			err = p.setupManagerPcapNG(groups)
			if err == nil && p.config.PcapFilter != "" {
				p.applyPcapFilter()
			}
		} else {
			err = p.setupManagerText(groups)
		}
	case handlers.ModeKeylog, handlers.ModeKey:
		err = p.setupManagerKeyLog(groups)
	case handlers.ModePcap, handlers.ModePcapng:
		err = p.setupManagerPcapNG(groups)
		if err == nil && p.config.PcapFilter != "" {
			p.Logger().Info().Str("filter", p.config.PcapFilter).Msg("Applying BPF filter to TC probes")
			p.applyPcapFilter()
		}
	}
	if err != nil {
		return err
	}

	numProbes, numMaps := 0, 0
	for _, lm := range p.managers {
		numProbes += len(lm.mgr.Probes)
		numMaps += len(lm.mgr.Maps)
	}
	event := p.Logger().Info()
	if p.config.multipleLibraries() {
		event = event.Strs("openssl_paths", p.config.OpensslPaths).Int("managers", len(p.managers))
	} else {
		event = event.Str("openssl_path", p.config.OpensslPath)
	}
	event.
		Str("capture_mode", p.config.CaptureMode).
		Int("num_probes", numProbes).
		Int("num_maps", numMaps).
		Msg("Setting up eBPF probes")

	for _, lm := range p.managers {
		for _, e := range lm.mgr.Probes {
			p.Logger().Debug().Str("probe", e.AttachToFuncName).Msg("Configured eBPF probe")
		}
	}

	return nil
}

// applyPcapFilter patches the configured BPF filter into the TC classifiers
// of the manager that captures packets.
func (p *Probe) applyPcapFilter() {
	ebpfFuncs := []string{base.TcFuncNameIngress, base.TcFuncNameEgress}
	for _, lm := range p.managers {
		if lm.capturesPackets {
			lm.mgr.InstructionPatchers = pkgebpf.PrepareInsnPatchers(lm.mgr, ebpfFuncs, p.config.PcapFilter)
		}
	}
}

// getManagerOptions returns eBPF manager options.
func (p *Probe) getManagerOptions(assetName string) (manager.Options, error) {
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

	if p.config.IsAndroid && strings.HasSuffix(assetName, "_core.o") {
		// Android TLS probes relocate against core kernel types. Giving the
		// loader vmlinux explicitly avoids parsing unrelated vendor modules.
		kernelTypes, err := btf.LoadKernelSpec()
		if err != nil {
			return manager.Options{}, fmt.Errorf("load vmlinux BTF: %w", err)
		}
		opts.VerifierOptions.Programs.KernelTypes = kernelTypes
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
	}

	return opts, nil
}

func (p *Probe) DecodeFun(em *ebpf.Map) (domain.EventDecoder, bool) {
	fun, found := p.eventFuncMaps[em]
	return fun, found
}

// connectDecoder decodes connection metadata for module-private processing.
type connectDecoder struct {
	probe *Probe
}

func (d *connectDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	event := &ConnDataEvent{}
	if err := event.DecodeFromBytes(data); err != nil {
		return nil, err
	}
	if err := event.Validate(); err != nil {
		return nil, err
	}
	return event, nil
}

func (d *connectDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &ConnDataEvent{}, true
}

func (d *connectDecoder) Preprocess(event domain.Event) error {
	conn, ok := event.(*ConnDataEvent)
	if !ok || conn == nil || d.probe == nil {
		return fmt.Errorf("invalid OpenSSL connection event or probe: %T", event)
	}
	d.probe.connections.observe(conn)
	return nil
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

// tlsEventDecoder implements domain.EventDecoder for TLS data events
type tlsEventDecoder struct {
	probe *Probe
}

func (d *tlsEventDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	event := &Event{}
	if err := event.DecodeFromBytes(data); err != nil {
		return nil, err
	}
	if err := event.Validate(); err != nil {
		return nil, err
	}
	if d.probe != nil {
		if conn, ok := d.probe.connections.lookup(event.Pid, event.Fd); ok {
			event.Tuple = conn.tuple
			event.Sock = conn.sock
			event.sourceIP = conn.sourceIP
			event.destinationIP = conn.destinationIP
			event.sourcePort = conn.sourcePort
			event.destinationPort = conn.destinationPort
		}
	}
	return event, nil
}

func (d *tlsEventDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &Event{}, true
}

// masterSecretEventDecoder implements domain.EventDecoder for master secret events
type masterSecretEventDecoder struct {
	//probe *Probe
}

func (d *masterSecretEventDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	if isBoringSSLKeylogEvent(data) {
		event := &BoringSSLKeylogEvent{}
		if err := event.DecodeFromBytes(data); err != nil {
			return nil, err
		}
		if err := event.Validate(); err != nil {
			return nil, err
		}
		return event, nil
	}

	event := &MasterSecretEvent{}
	if err := event.DecodeFromBytes(data); err != nil {
		return nil, err
	}
	if err := event.Validate(); err != nil {
		return nil, err
	}

	// Decoder errors are returned to the reader, which reports them through the
	// operational logger. Direct stdout diagnostics would corrupt pcapng stdout.
	return event, nil
}

func (d *masterSecretEventDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &MasterSecretEvent{}, true
}
