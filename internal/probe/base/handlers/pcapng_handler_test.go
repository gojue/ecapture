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
	"encoding/binary"
	stderrors "errors"
	"os"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"
	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/logger"
	"github.com/gojue/ecapture/v2/internal/output/pcapng"
)

// mockPcapngSink wraps bytes.Buffer to implement ByteSink for testing.
type mockPcapngSink struct {
	*bytes.Buffer
}

func newMockPcapngSink() *mockPcapngSink {
	return &mockPcapngSink{Buffer: &bytes.Buffer{}}
}

func (m *mockPcapngSink) Close() error {
	return nil
}

func (m *mockPcapngSink) Name() string {
	return "mock-pcapng-sink"
}

func (m *mockPcapngSink) Flush() error {
	return nil
}

// mockPacketEvent is a mock implementation of PacketEvent for testing.
type mockPacketEvent struct {
	pid            uint32
	comm           string
	endpoint       uint32
	args           []byte
	truncated      bool
	timestamp      uint64
	packetData     []byte
	packetLen      uint32
	interfaceIndex uint32
	srcIP          string
	dstIP          string
	srcPort        uint16
	dstPort        uint16
}

func (m *mockPacketEvent) GetTimestamp() uint64              { return m.timestamp }
func (m *mockPacketEvent) GetPacketData() []byte             { return m.packetData }
func (m *mockPacketEvent) GetPacketLen() uint32              { return m.packetLen }
func (m *mockPacketEvent) GetInterfaceIndex() uint32         { return m.interfaceIndex }
func (m *mockPacketEvent) GetSrcIP() string                  { return m.srcIP }
func (m *mockPacketEvent) GetDstIP() string                  { return m.dstIP }
func (m *mockPacketEvent) GetSrcPort() uint16                { return m.srcPort }
func (m *mockPacketEvent) GetDstPort() uint16                { return m.dstPort }
func (m *mockPacketEvent) DecodeFromBytes(data []byte) error { return nil }
func (m *mockPacketEvent) Validate() error                   { return nil }
func (m *mockPacketEvent) String() string                    { return "packet event" }
func (m *mockPacketEvent) StringHex() string                 { return "7061636b6574206576656e74" }
func (m *mockPacketEvent) Clone() domain.Event               { return &mockPacketEvent{} }
func (m *mockPacketEvent) Type() domain.EventType            { return domain.EventTypeOutput }
func (m *mockPacketEvent) UUID() string                      { return "" }

func newTestLogger() *logger.Logger {
	return logger.New(os.Stdout, true)
}

func TestNewPcapngHandler(t *testing.T) {
	sink := newMockPcapngSink()

	handler, err := NewPcapngHandler(sink, "test-interface", "tcp port 80", newTestLogger())
	if err != nil {
		t.Fatalf("NewPcapngHandler returned error: %v", err)
		return
	}
	if handler == nil {
		t.Fatal("NewPcapngHandler returned nil")
		return
	}
	if handler.session == nil {
		t.Error("PcapngHandler session not set correctly")
	}
	defer func() { _ = handler.Close() }()
}

func TestNewPcapngHandler_NilSink(t *testing.T) {
	handler, err := NewPcapngHandler(nil, "test-interface", "tcp port 80", newTestLogger())
	if err == nil {
		t.Fatal("NewPcapngHandler should return error for nil sink")
		return
	}
	if handler != nil {
		t.Fatal("NewPcapngHandler should return nil handler for nil sink")
	}
}

func TestPcapngHandler_Handle(t *testing.T) {
	sink := newMockPcapngSink()
	handler, err := NewPcapngHandler(sink, "test-interface", "tcp port 80", newTestLogger())
	if err != nil {
		t.Fatalf("NewPcapngHandler returned error: %v", err)
		return
	}
	defer func() { _ = handler.Close() }()

	event := &mockPacketEvent{
		timestamp:      1234567890000000000,            // nanoseconds
		packetData:     []byte{0x45, 0x00, 0x00, 0x3c}, // IP header start
		packetLen:      60,
		interfaceIndex: 0,
		srcIP:          "192.168.1.100",
		dstIP:          "192.168.1.1",
		srcPort:        12345,
		dstPort:        443,
	}

	err = handler.Handle(event)
	if err != nil {
		t.Fatalf("Handle returned error: %v", err)
		return
	}

	// PCAPNG data is binary, so just verify the stream is non-empty.
	if sink.Len() == 0 {
		t.Error("expected data to be written to pcapng stream")
	}
}

func TestPcapngHandlerConvertsMonotonicPacketTimestamp(t *testing.T) {
	sink := newMockPcapngSink()
	handler, err := NewLowLatencyPcapngHandler(sink, "lo", "", newTestLogger())
	if err != nil {
		t.Fatalf("NewLowLatencyPcapngHandler: %v", err)
	}
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		t.Fatalf("CLOCK_MONOTONIC: %v", err)
	}
	before := time.Now()
	if err := handler.Handle(&mockPacketEvent{
		timestamp: uint64(mono.Nano()), packetData: make([]byte, 60), packetLen: 60,
	}); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if err := handler.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	after := time.Now()
	reader, err := pcapgo.NewNgReader(bytes.NewReader(sink.Bytes()), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader: %v", err)
	}
	_, capture, err := reader.ReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	if capture.Timestamp.Before(before.Add(-time.Second)) || capture.Timestamp.After(after.Add(time.Second)) {
		t.Fatalf("pcapng timestamp = %s, expected capture time near %s", capture.Timestamp, before)
	}
}

func TestPcapngHandler_Handle_UsesWallClockTimestamp(t *testing.T) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Skipf("clock_gettime unavailable: %v", err)
	}
	sink := newMockPcapngSink()
	handler, err := NewPcapngHandler(sink, "test-interface", "", newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	event := &mockPacketEvent{
		timestamp:  uint64(ts.Sec*1e9 + ts.Nsec),
		packetData: []byte{0x45, 0x00, 0x00, 0x14},
		packetLen:  4,
	}
	if err = handler.Handle(event); err != nil {
		t.Fatal(err)
	}
	if err = handler.Close(); err != nil {
		t.Fatal(err)
	}

	reader, err := pcapgo.NewNgReader(bytes.NewReader(sink.Bytes()), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("parse pcapng: %v", err)
	}
	_, ci, err := reader.ReadPacketData()
	if err != nil {
		t.Fatalf("read packet: %v", err)
	}
	if ci.Timestamp.Year() < 2020 {
		t.Fatalf("packet timestamp %v is not wall-clock time", ci.Timestamp)
	}
	if d := time.Since(ci.Timestamp); d < -time.Minute || d > time.Minute {
		t.Fatalf("packet timestamp %v is %v away from now", ci.Timestamp, d)
	}
}

func TestPcapngHandler_Handle_NilEvent(t *testing.T) {
	sink := newMockPcapngSink()
	handler, err := NewPcapngHandler(sink, "test-interface", "tcp port 80", newTestLogger())
	if err != nil {
		t.Fatalf("NewPcapngHandler returned error: %v", err)
		return
	}
	defer func() { _ = handler.Close() }()

	err = handler.Handle(nil)
	if err == nil {
		t.Error("Handle should reject nil events")
	}
}

// mockNonPacketEvent is a mock event that doesn't implement PacketEvent
type mockNonPacketEvent struct{}

func (m *mockNonPacketEvent) DecodeFromBytes(data []byte) error { return nil }
func (m *mockNonPacketEvent) Validate() error                   { return nil }
func (m *mockNonPacketEvent) String() string                    { return "" }
func (m *mockNonPacketEvent) StringHex() string                 { return "" }
func (m *mockNonPacketEvent) Clone() domain.Event               { return &mockNonPacketEvent{} }
func (m *mockNonPacketEvent) Type() domain.EventType            { return domain.EventTypeOutput }
func (m *mockNonPacketEvent) UUID() string                      { return "" }

func TestPcapngHandler_Handle_InvalidEventType(t *testing.T) {
	sink := newMockPcapngSink()
	handler, err := NewPcapngHandler(sink, "test-interface", "tcp port 80", newTestLogger())
	if err != nil {
		t.Fatalf("NewPcapngHandler returned error: %v", err)
		return
	}
	defer func() { _ = handler.Close() }()

	var event domain.Event = &mockNonPacketEvent{}
	err = handler.Handle(event)
	if err == nil {
		t.Error("Handle should reject unsupported non-packet events")
	}
}

func (m *mockPacketEvent) GetPid() uint32             { return m.pid }
func (m *mockPacketEvent) GetComm() string            { return m.comm }
func (m *mockPacketEvent) GetProcessEndpoint() uint32 { return m.endpoint }
func (m *mockPacketEvent) GetProcessArgs() []byte     { return m.args }

func TestPcapngProcessTrailerFileAndStream(t *testing.T) {
	for _, lowLatency := range []bool{false, true} {
		sink := newMockPcapngSink()
		handler, err := newPcapngHandler(sink, "lo", "", newTestLogger(), lowLatency)
		if err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, 74)
		raw[12], raw[13], raw[14] = 8, 0, 0x45
		binary.BigEndian.PutUint16(raw[16:], 60)
		want := bytes.Clone(raw)
		var mono unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
			t.Fatal(err)
		}
		for _, pid := range []uint32{4242, 0} {
			if err := handler.Handle(&mockPacketEvent{timestamp: uint64(mono.Nano()), packetData: raw, packetLen: uint32(len(raw)), pid: pid, comm: "client\x00junk", endpoint: 1, args: []byte("client\x00two words\x00\x00")}); err != nil {
				t.Fatal(err)
			}
		}
		if err := handler.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, want) {
			t.Fatal("mutated captured bytes")
		}
		if bytes.Count(sink.Bytes(), []byte("eCapture argv v1 0 Y2xpZW50AHR3byB3b3JkcwAA")) != 1 {
			t.Fatal("handler lost argv or attributed an unknown PID")
		}
		reader, err := pcapgo.NewNgReader(bytes.NewReader(sink.Bytes()), pcapgo.DefaultNgReaderOptions)
		if err != nil {
			t.Fatal(err)
		}
		packet, ci, err := reader.ReadPacketData()
		if err != nil {
			t.Fatal(err)
		}
		expected := append(bytes.Clone(want), []byte{0xcc, 0x0c, 0x4c, 0xfc, 0, 0, 0x10, 0x92, 6, 'c', 'l', 'i', 'e', 'n', 't', 1, 1, 0, 0, 0, 0}...)
		if !bytes.Equal(packet, expected) || ci.CaptureLength != len(expected) || ci.Length != len(expected) {
			t.Fatal("pcapng lost process trailer or changed network bytes")
		}
		packet, _, err = reader.ReadPacketData()
		if err != nil || !bytes.Equal(packet, want) {
			t.Fatal("unknown attribution changed original packet")
		}
	}
}

func (m *mockPacketEvent) GetProcessArgsTruncated() bool { return m.truncated }

type recordingPcapngObserver struct {
	packets []domain.CapturedPacket
	keylogs [][]byte
	err     error
}

func (o *recordingPcapngObserver) PublishPacket(_ context.Context, packet domain.CapturedPacket) error {
	packet.Data = bytes.Clone(packet.Data)
	packet.ProcessArgs = bytes.Clone(packet.ProcessArgs)
	o.packets = append(o.packets, packet)
	return o.err
}

func (o *recordingPcapngObserver) PublishKeylog(_ context.Context, data []byte) error {
	o.keylogs = append(o.keylogs, bytes.Clone(data))
	return o.err
}

func TestPcapngObserversReceiveNormalizedInputsDespiteAnotherFailure(t *testing.T) {
	wantErr := stderrors.New("observer failed")
	failed, healthy := &recordingPcapngObserver{err: wantErr}, &recordingPcapngObserver{}
	sink := newMockPcapngSink()
	handler, err := NewPcapngHandler(sink, "lo", "", newTestLogger(), failed, healthy)
	if err != nil {
		t.Fatal(err)
	}
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		t.Fatal(err)
	}
	packet := &mockPacketEvent{
		timestamp: uint64(mono.Nano()), packetData: make([]byte, 60), packetLen: 60,
		pid: 1234, comm: "test", endpoint: 1, args: []byte("test\x00"),
	}
	if err := handler.Handle(packet); !stderrors.Is(err, wantErr) {
		t.Fatalf("Handle error = %v", err)
	}
	if len(healthy.packets) != 1 || len(failed.packets) != 1 {
		t.Fatal("observer failure skipped another observer")
	}
	got := healthy.packets[0]
	if time.Since(got.Timestamp).Abs() > time.Second || got.PID != 1234 || got.ProcessEndpoint != 1 || !bytes.Equal(got.ProcessArgs, packet.args) {
		t.Fatal("observer lost normalized timestamp or process metadata")
	}
	packet.packetData[0] = 9
	if got.Data[0] != 0 {
		t.Fatal("observer retained producer buffer")
	}
	adapter := pcapng.NewKeylogAdapter(handler.Session(), failed, healthy)
	input := []byte("CLIENT_RANDOM aa bb\r\n")
	if _, err := adapter.Write(input); !stderrors.Is(err, wantErr) {
		t.Fatalf("keylog observer error = %v", err)
	}
	if len(healthy.keylogs) != 1 || !bytes.Equal(healthy.keylogs[0], []byte("CLIENT_RANDOM aa bb\n")) {
		t.Fatal("observer lost normalized keylog bytes")
	}
	if err := adapter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := handler.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(sink.Bytes(), healthy.keylogs[0]) {
		t.Fatal("observer failure skipped the native DSB")
	}
}

type flushFailingPcapngSink struct {
	*mockPcapngSink
	err error
}

func (s *flushFailingPcapngSink) Flush() error { return s.err }

// A capture that saw no packet (an idle interface, or a reload before any
// traffic) must not fail Close: that error ended the process on reload.
func TestPcapngHandlerCloseWithoutPacketsSucceeds(t *testing.T) {
	for _, lowLatency := range []bool{false, true} {
		var logs bytes.Buffer
		handler, err := newPcapngHandler(newMockPcapngSink(), "lo", "", logger.New(&logs, false), lowLatency)
		if err != nil {
			t.Fatal(err)
		}
		if err := handler.Close(); err != nil {
			t.Fatalf("lowLatency=%v: Close of an empty capture = %v, want nil", lowLatency, err)
		}
		if !bytes.Contains(logs.Bytes(), []byte("nothing captured")) {
			t.Fatalf("lowLatency=%v: empty capture was not reported in the log: %q", lowLatency, logs.String())
		}
		if err := handler.Close(); err != nil {
			t.Fatalf("lowLatency=%v: repeated Close = %v", lowLatency, err)
		}
	}
}

// Only the empty-capture notice is downgraded; a real output failure still
// fails Close.
func TestPcapngHandlerCloseKeepsOutputFailures(t *testing.T) {
	sink := &flushFailingPcapngSink{mockPcapngSink: newMockPcapngSink()}
	handler, err := NewPcapngHandler(sink, "lo", "", logger.New(&bytes.Buffer{}, false))
	if err != nil {
		t.Fatal(err)
	}
	wantErr := stderrors.New("flush failed")
	sink.err = wantErr
	if err := handler.Close(); !stderrors.Is(err, wantErr) {
		t.Fatalf("Close error = %v, want %v", err, wantErr)
	}
}
