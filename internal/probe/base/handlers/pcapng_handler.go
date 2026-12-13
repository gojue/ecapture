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

package handlers

import (
	"bytes"
	"context"
	stderrors "errors"
	"math"
	"sync"
	"time"

	"github.com/google/gopacket"
	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/logger"
	"github.com/gojue/ecapture/v2/internal/output/pcapng"
	"github.com/gojue/ecapture/v2/internal/output/writers"
)

// PacketEvent defines the interface for network packet events.
// This is used for PCAP/PCAPNG capture mode.
type PacketEvent interface {
	domain.Event
	GetTimestamp() uint64
	GetPacketData() []byte
	GetPacketLen() uint32
	GetPid() uint32
	GetComm() string
	GetProcessEndpoint() uint32
	GetProcessArgs() []byte
	GetProcessArgsTruncated() bool
	// GetInterfaceIndex returns the network interface index
	// Set to 0 by default because the monitored interface is the first one in pcapng header
	// See: https://github.com/gojue/ecapture/issues/347
	GetInterfaceIndex() uint32
	// Connection tuple information
	GetSrcIP() string
	GetDstIP() string
	GetSrcPort() uint16
	GetDstPort() uint16
}

// packets of TC probe
type TcPacket struct {
	info gopacket.CaptureInfo
	data []byte
}

type NetCaptureData struct {
	PacketLength     uint32 `json:"pktLen"`
	ConfigIfaceIndex uint32 `json:"ifIndex"`
}

type Option func(*PcapngHandler) error

// WithInterfaceName sets the network interface name for the pcapng session.
func WithInterfaceName(ifName string) Option {
	return func(h *PcapngHandler) error {
		h.ifName = ifName
		return nil
	}
}

// WithFilter sets the BPF filter for the pcapng session.
func WithFilter(filter string) Option {
	return func(h *PcapngHandler) error {
		h.filter = filter
		return nil
	}
}

// WithLogger sets the logger for the PcapngHandler (currently unused, but can be used for future logging enhancements).
func WithLogger(logger *logger.Logger) Option {
	return func(h *PcapngHandler) error {
		// Currently no logger is used in PcapngHandler, but we can add logging in the future if needed.
		h.logger = logger
		return nil
	}
}

// PcapngHandler handles packet events by writing them in PCAPNG format.
// PCAPNG (Packet Capture Next Generation) is the modern packet capture format
// that can be analyzed with Wireshark and other network analysis tools.
type PcapngHandler struct {
	sink            writers.ByteSink
	session         *pcapng.Session
	mu              sync.Mutex
	masterKeyBuffer *bytes.Buffer
	ifName          string
	filter          string
	logger          *logger.Logger
	closed          bool
	closeErr        error
	clockOffsetNs   int64
	clockSampledAt  time.Time
	observers       []domain.PcapngObserver
}

func (h *PcapngHandler) Writer() writers.OutputWriter {
	return h.sink
}

func (h *PcapngHandler) Supports(event domain.Event) bool {
	return isPacketEvent(event)
}

func isPacketEvent(event domain.Event) bool {
	if event == nil {
		return false
	}
	_, ok := event.(PacketEvent)
	return ok
}

// NewPcapngHandler creates a new PcapngHandler with the provided byte sink.
func NewPcapngHandler(sink writers.ByteSink, ifName, filter string, lger *logger.Logger, observers ...domain.PcapngObserver) (*PcapngHandler, error) {
	return newPcapngHandler(sink, ifName, filter, lger, false, observers...)
}

// NewLowLatencyPcapngHandler is used when an SDK consumer can recover from
// DSBs arriving after packets and needs prompt packet delivery.
func NewLowLatencyPcapngHandler(sink writers.ByteSink, ifName, filter string, lger *logger.Logger) (*PcapngHandler, error) {
	return newPcapngHandler(sink, ifName, filter, lger, true)
}

func newPcapngHandler(sink writers.ByteSink, ifName, filter string, lger *logger.Logger, lowLatency bool, observers ...domain.PcapngObserver) (*PcapngHandler, error) {
	if sink == nil {
		return nil, errors.New(errors.ErrCodeResourceAllocation, "pcapng sink cannot be nil")
	}

	// Create a pcapng session with Ethernet link type and 65535 snaplen.
	newSession := pcapng.NewSession
	if lowLatency {
		newSession = pcapng.NewLowLatencySession
	}
	session, err := newSession(sink, 65535, ifName, filter, lger)
	if err != nil {
		return nil, errors.Wrap(errors.ErrCodeResourceAllocation, "failed to create pcapng session", err)
	}

	return &PcapngHandler{
		sink:            sink,
		session:         session,
		masterKeyBuffer: bytes.NewBuffer(nil),
		logger:          lger,
		observers:       append([]domain.PcapngObserver(nil), observers...),
	}, nil
}

// Handle processes a packet event and writes it to the pcapng file.
func (h *PcapngHandler) Handle(event domain.Event) error {
	if !h.Supports(event) {
		return errors.New(errors.ErrCodeEventDispatch, "pcapng handler does not support event")
	}
	pktEvent := event.(PacketEvent)

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New(errors.ErrCodeEventDispatch, "pcapng handler is closed")
	}

	// Get packet data
	packetData := pktEvent.GetPacketData()
	if len(packetData) == 0 {
		h.logger.Debug().Msg("packet data is empty")
		return nil // Empty packet, skip
	}

	// TC packet timestamps come from bpf_ktime_get_ns (CLOCK_MONOTONIC),
	// whereas pcapng packet timestamps and SDK HTTP events use Unix time.
	// Refresh the offset so long-running captures follow wall-clock changes.
	if h.clockSampledAt.IsZero() || time.Since(h.clockSampledAt) >= time.Second {
		wallBefore := time.Now()
		var mono unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
			return errors.Wrap(errors.ErrCodeEventDispatch, "read monotonic clock for pcapng timestamp", err)
		}
		wallAfter := time.Now()
		h.clockOffsetNs = wallBefore.Add(wallAfter.Sub(wallBefore)/2).UnixNano() - mono.Nano()
		h.clockSampledAt = wallAfter
	}
	packetNs := pktEvent.GetTimestamp()
	if packetNs > math.MaxInt64 || int64(packetNs) > math.MaxInt64-h.clockOffsetNs {
		return errors.New(errors.ErrCodeEventDispatch, "pcapng packet timestamp overflows Unix nanoseconds")
	}
	timestamp := time.Unix(0, int64(packetNs)+h.clockOffsetNs)

	// Write packet to pcapng file
	var failures []error
	if err := h.session.WritePacketWithProcess(packetData, timestamp, pktEvent.GetPid(), pktEvent.GetComm(), pktEvent.GetProcessEndpoint(), pktEvent.GetProcessArgs(), pktEvent.GetProcessArgsTruncated()); err != nil {
		failures = append(failures, errors.Wrap(errors.ErrCodeEventDispatch, "failed to write packet to pcapng", err))
	}
	packet := domain.CapturedPacket{
		Data: packetData, Timestamp: timestamp, PID: pktEvent.GetPid(), ProcessName: pktEvent.GetComm(),
		ProcessEndpoint: pktEvent.GetProcessEndpoint(), ProcessArgs: pktEvent.GetProcessArgs(),
		ProcessArgsTruncated: pktEvent.GetProcessArgsTruncated(),
	}
	for _, observer := range h.observers {
		// Observers consume borrowed packet bytes synchronously and copy any
		// data they queue, just as Session.WritePacketWithProcess does.
		if err := observer.PublishPacket(context.Background(), packet); err != nil {
			failures = append(failures, errors.Wrap(errors.ErrCodeEventDispatch, "failed to publish pcapng packet", err))
		}
	}
	return stderrors.Join(failures...)
}

// Close closes the handler and releases resources.
func (h *PcapngHandler) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return h.closeErr
	}
	h.closed = true

	var closeErrors []error
	if h.session != nil {
		err := h.session.Close()
		if pcapng.IsEmptyCapture(err) {
			// An idle interface or a reload before any traffic is not an
			// output failure; returning it would end the process.
			if h.logger != nil {
				h.logger.Warn().Err(err).Msg("pcapng capture finished without packets")
			}
			err = nil
		}
		closeErrors = append(closeErrors, err)
	}
	if h.sink != nil {
		closeErrors = append(closeErrors, h.sink.Flush(), h.sink.Close())
	}
	h.closeErr = stderrors.Join(closeErrors...)
	return h.closeErr
}

// Name returns the handler's identifier.
func (h *PcapngHandler) Name() string {
	return ModePcapng
}

func (h *PcapngHandler) Session() *pcapng.Session {
	return h.session
}
