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

// Probe implements the OpenSSL TLS tracing probe.
// Supports Text mode, Keylog mode, and Pcap mode.
type Probe struct {
	*base.BaseProbe
	config           *Config
	bpfManager       *manager.Manager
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
	// Load eBPF bytecode
	bpfFileName, err := p.BaseProbe.SelectBytecode("bytecode/" + p.config.GetBPFFileName())
	if err != nil {
		return errors.NewEBPFLoadError("openssl bytecode selection", err)
	}

	// getSslBpfFile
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
	opts, err := p.getManagerOptions(bpfFileName)
	if err != nil {
		return errors.NewEBPFLoadError("openssl CO-RE target BTF", err)
	}
	if err := p.bpfManager.InitWithOptions(bytes.NewReader(byteBuf), opts); err != nil {
		return errors.NewEBPFLoadError("openssl manager init", err)
	}

	// Start eBPF manager
	if err := p.bpfManager.Start(); err != nil {
		return errors.NewEBPFAttachError("openssl manager start", err)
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

		// Add to eventMaps and map the actual *ebpf.Map to decoder
		p.eventMaps = append(p.eventMaps, em)
		p.eventFuncMaps[em] = decoder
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

	// Stop eBPF manager
	if p.bpfManager != nil {
		p.Logger().Debug().Msg("Stopping eBPF manager")
		if err := p.bpfManager.Stop(manager.CleanAll); err != nil {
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

func (p *Probe) setupManagerText() error {
	var probes []*manager.Probe
	var maps []*manager.Map
	// Base TLS events map (used by all modes for SSL_read/SSL_write data)
	maps = append(maps, &manager.Map{Name: "tls_events"})
	maps = append(maps, &manager.Map{Name: "connect_events"})
	p.mapNameToDecoder["tls_events"] = &tlsEventDecoder{probe: p}
	p.mapNameToDecoder["connect_events"] = &connectDecoder{probe: p}

	for i, lib := range p.config.libraries() {
		if lib.Path == "" {
			return errors.NewConfigurationError("openssl_path is required for OpenSSL probe", nil)
		}
		probes = append(probes, libraryProbes(textProbes(lib.Path), i)...)
	}

	p.bpfManager = &manager.Manager{
		Probes: probes,
		Maps:   maps,
	}
	return nil
}

// textProbes returns the text-mode probes of one library followed by the
// connection tracking kprobes, which do not belong to any library.
func textProbes(opensslPath string) []*manager.Probe {
	// TEXT mode: Only SSL_read/SSL_write probes for data capture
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

		// --------------------------------------------------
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

		// --------------------------------------------------

		// openssl masterkey
		/*{
			Section:          "uprobe/SSL_write_key",
			EbpfFuncName:     "probe_ssl_master_key",
			AttachToFuncName: m.masterHookFuncs,
			BinaryPath:       binaryPath,
			UID:              "uprobe_ssl_master_key",
		},*/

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

func (p *Probe) setupManagerPcapNG() error {
	var probes []*manager.Probe
	var maps []*manager.Map
	// PCAP mode: TC probes for network capture + master secret probe
	// Validate network interface is configured
	if p.config.Ifname == "" {
		return errors.NewConfigurationError("ifname is required for pcap mode", nil)
	}
	// Master secret events map for keylog in pcapng
	maps = append(maps, &manager.Map{Name: "mastersecret_events"})
	p.mapNameToDecoder["mastersecret_events"] = &masterSecretEventDecoder{}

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
	p.mapNameToDecoder["mastersecret_events"] = &masterSecretEventDecoder{}

	// These maps don't need decoders (used internally by eBPF)
	maps = append(maps, &manager.Map{Name: "skb_data_buffer_heap"})
	maps = append(maps, &manager.Map{Name: "network_map"})

	p.Logger().Info().Str("ifname", p.config.Ifname).Int("decoder", len(p.mapNameToDecoder)).Msg("Configuring TC probes for network capture in pcapng mode")

	// Add master secret extraction
	secretProbes, secretMaps := p.masterSecretProbes("pcapNG")
	probes = append(probes, secretProbes...)
	maps = append(maps, secretMaps...)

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

func (p *Probe) setupManagerKeyLog() error {

	keylogAddr := p.config.GetEventCollectorAddr()
	if keylogAddr == "" {
		return fmt.Errorf("keylog mode requires --keylogfile")
	}

	var probes []*manager.Probe
	var maps []*manager.Map
	// KEYLOG mode: Master secret extraction probes
	maps = append(maps, &manager.Map{Name: "mastersecret_events"})
	p.mapNameToDecoder["mastersecret_events"] = &masterSecretEventDecoder{}

	// Add master secret extraction probes based on OpenSSL version
	secretProbes, secretMaps := p.masterSecretProbes("KeyLog")
	probes = append(probes, secretProbes...)
	maps = append(maps, secretMaps...)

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

	p.bpfManager = &manager.Manager{
		Probes: probes,
		Maps:   maps,
	}
	return nil
}

// masterSecretProbes returns the master secret extraction probes of every
// configured library, and the maps they need beyond mastersecret_events.
func (p *Probe) masterSecretProbes(mode string) ([]*manager.Probe, []*manager.Map) {
	var probes []*manager.Probe
	var maps []*manager.Map
	needsHandshakeMap := false
	for i, lib := range p.config.libraries() {
		p.Logger().Info().Fields(p.libraryLogFields(lib)).Strs("keylog_hook_funcs", lib.MasterHookFuncs).Msg("Configuring master secret extraction probes for " + mode + " mode")
		var libProbes []*manager.Probe
		if lib.IsBoringSSL && lib.BoringSSLKeylogAddr != 0 {
			libProbes = append(libProbes, &manager.Probe{
				Section:          "uprobe/bssl_keylog",
				EbpfFuncName:     "uprobe_bssl_keylog",
				AttachToFuncName: "ssl_log_secret",
				BinaryPath:       lib.Path,
				UID:              "uprobe_bssl_keylog",
				UAddress:         lib.BoringSSLKeylogAddr,
			})
		} else if lib.IsBoringSSL {
			if lib.boringSSLKeylogErr != "" {
				p.Logger().Warn().Fields(p.libraryLogFields(lib)).Str("reason", lib.boringSSLKeylogErr).
					Msg("BoringSSL ssl_log_secret unavailable; falling back to SSL_do_handshake")
			}
			needsHandshakeMap = true
			for _, masterFunc := range lib.MasterHookFuncs {
				libProbes = append(libProbes, &manager.Probe{
					Section:          "uprobe/bssl_do_handshake",
					EbpfFuncName:     "uprobe_bssl_do_handshake",
					AttachToFuncName: masterFunc,
					BinaryPath:       lib.Path,
					UID:              fmt.Sprintf("uprobe_bssl_hs_%s", masterFunc),
				})
				libProbes = append(libProbes, &manager.Probe{
					Section:          "uretprobe/bssl_do_handshake",
					EbpfFuncName:     "uretprobe_bssl_do_handshake",
					AttachToFuncName: masterFunc,
					BinaryPath:       lib.Path,
					UID:              fmt.Sprintf("uretprobe_bssl_hs_%s", masterFunc),
				})
			}
		} else {
			for _, masterFunc := range lib.MasterHookFuncs {
				libProbes = append(libProbes, &manager.Probe{
					Section:          "uprobe/SSL_write_key",
					EbpfFuncName:     "probe_ssl_master_key",
					AttachToFuncName: masterFunc,
					BinaryPath:       lib.Path,
					UID:              fmt.Sprintf("uprobe_smk_%s", masterFunc),
				})
			}
		}
		probes = append(probes, libraryProbes(libProbes, i)...)
	}
	if needsHandshakeMap {
		maps = append(maps, &manager.Map{Name: "bssl_do_handshake_map"})
	}
	return probes, maps
}

// libraryProbes prepares the probes of the library at index for the manager
// all libraries share. The first library keeps its probes and their
// historical UIDs. A further library gets UIDs that are unique within the
// manager and drops the probes that do not attach to a library, which the
// first library already supplied.
func libraryProbes(probes []*manager.Probe, index int) []*manager.Probe {
	if index == 0 {
		return probes
	}
	kept := make([]*manager.Probe, 0, len(probes))
	for _, probe := range probes {
		if probe.BinaryPath == "" {
			continue
		}
		uid := probe.UID
		if uid == "" {
			uid = probe.EbpfFuncName
		}
		probe.UID = fmt.Sprintf("%s_lib%d", uid, index)
		kept = append(kept, probe)
	}
	return kept
}

// libraryLogFields returns the fields that identify a library in per-library
// log lines. It is empty with a single library, whose log lines are unchanged.
func (p *Probe) libraryLogFields(lib LibraryInfo) map[string]any {
	if p.config.multipleLibraries() {
		return map[string]any{"library": lib.Path}
	}
	return nil
}

// setupManager configures the eBPF manager with probes and maps.
// This method also configures decoder mappings by map name (mapNameToDecoder).
// The actual *ebpf.Map to decoder mapping (eventFuncMaps) is created in retrieveEventMaps().
func (p *Probe) setupManager() error {
	var err error
	// Mode-specific probe and map setup
	switch p.config.CaptureMode {
	case handlers.ModeText:
		if p.config.TextSource == handlers.TextSourcePcapng {
			err = p.setupManagerPcapNG()
			if err == nil && p.config.PcapFilter != "" {
				ebpfFuncs := []string{base.TcFuncNameIngress, base.TcFuncNameEgress}
				p.bpfManager.InstructionPatchers = pkgebpf.PrepareInsnPatchers(p.bpfManager, ebpfFuncs, p.config.PcapFilter)
			}
		} else {
			err = p.setupManagerText()
		}
	case handlers.ModeKeylog, handlers.ModeKey:
		err = p.setupManagerKeyLog()
	case handlers.ModePcap, handlers.ModePcapng:
		err = p.setupManagerPcapNG()
		if err == nil && p.config.PcapFilter != "" {
			p.Logger().Info().Str("filter", p.config.PcapFilter).Msg("Applying BPF filter to TC probes")
			ebpfFuncs := []string{base.TcFuncNameIngress, base.TcFuncNameEgress}
			p.bpfManager.InstructionPatchers = pkgebpf.PrepareInsnPatchers(p.bpfManager, ebpfFuncs, p.config.PcapFilter)
		}
	}
	if err != nil {
		return err
	}
	event := p.Logger().Info()
	if p.config.multipleLibraries() {
		event = event.Strs("openssl_paths", p.config.OpensslPaths)
	} else {
		event = event.Str("openssl_path", p.config.OpensslPath)
	}
	event.
		Str("capture_mode", p.config.CaptureMode).
		Int("num_probes", len(p.bpfManager.Probes)).
		Int("num_maps", len(p.bpfManager.Maps)).
		Msg("Setting up eBPF probes")

	for _, e := range p.bpfManager.Probes {
		p.Logger().Debug().Str("probe", e.AttachToFuncName).Msg("Configured eBPF probe")
	}

	return nil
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
