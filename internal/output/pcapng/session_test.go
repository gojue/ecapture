// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pcapng

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/rs/zerolog"

	lger "github.com/gojue/ecapture/v2/internal/logger"
	"github.com/gojue/ecapture/v2/internal/output/writers"
)

func TestSessionProcessArgsOptionsKeepPacketBytes(t *testing.T) {
	for _, rawArgs := range [][]byte{[]byte("tool\x00two words\x00\x00参数\x00\xff\x00"), append(bytes.Repeat([]byte{'x'}, 255), 0), bytes.Repeat([]byte{'x'}, 256)} {
		var output bytes.Buffer
		writer, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatal(err)
		}
		s := &Session{encoder: writer, sink: writers.NewIOWriterAdapter(&output, "memory"), queueReady: make(chan struct{}, 1)}
		packet, timestamp := make([]byte, 60), time.Unix(100, 12345)
		args := bytes.Clone(rawArgs)
		truncated := rawArgs[len(rawArgs)-1] != 0
		if err := s.WritePacketWithProcess(packet, timestamp, 42, "tool", 1, args, truncated); err != nil {
			t.Fatal(err)
		}
		args[0] = '!'
		s.tcPackets, _ = s.takePendingData()
		if _, err := s.savePcapng(); err != nil {
			t.Fatal(err)
		}
		reader, err := pcapgo.NewNgReader(bytes.NewReader(output.Bytes()), pcapgo.DefaultNgReaderOptions)
		if err != nil {
			t.Fatal(err)
		}
		data, ci, err := reader.ReadPacketData()
		if err != nil {
			t.Fatal(err)
		}
		// The released reader ignores comment options, retaining all existing bytes.
		if !bytes.Equal(data[:60], packet) || !bytes.Equal(data[60:], []byte{0xcc, 0x0c, 0x4c, 0xfc, 0, 0, 0, 42, 4, 't', 'o', 'o', 'l', 1, 1, 0, 0, 0, 0}) || ci.CaptureLength != len(data) || ci.Length != len(data) || !ci.Timestamp.Equal(timestamp) {
			t.Fatal("argv changed packet bytes, lengths or timestamp")
		}
		var encoded strings.Builder
		for blocks := output.Bytes(); len(blocks) > 0; {
			n := int(binary.LittleEndian.Uint32(blocks[4:]))
			if binary.LittleEndian.Uint32(blocks) == 6 {
				options := blocks[28+(len(data)+3)&^3 : n-4]
				for binary.LittleEndian.Uint16(options) != 0 {
					l := int(binary.LittleEndian.Uint16(options[2:]))
					var flag int
					var payload string
					if _, err := fmt.Sscanf(string(options[4:4+l]), "eCapture argv v1 %d %s", &flag, &payload); err != nil || (flag == 1) != truncated {
						t.Fatal("invalid argv comment")
					}
					encoded.WriteString(payload)
					options = options[4+(l+3)&^3:]
				}
			}
			blocks = blocks[n:]
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded.String())
		if err != nil || !bytes.Equal(decoded, rawArgs) {
			t.Fatal("argv truncated or aliased")
		}
	}
}

func TestSessionQueuesBurstWithoutDrop(t *testing.T) {
	t.Parallel()

	pw := &Session{
		queueReady: make(chan struct{}, 1),
	}

	const packetCount = 4096
	for i := 0; i < packetCount; i++ {
		if err := pw.WritePacket([]byte{byte(i)}, time.Unix(0, int64(i))); err != nil {
			t.Fatalf("WritePacket() packet %d error = %v; burst packets must be queued", i, err)
		}
		if err := pw.WriteKeyLog([]byte{byte(i)}); err != nil {
			t.Fatalf("WriteKeyLog() entry %d error = %v; burst keylogs must be queued", i, err)
		}
	}
	if got := len(pw.pendingPackets); got != packetCount {
		t.Fatalf("queued packet count = %d, want %d", got, packetCount)
	}
	if got := len(pw.pendingKeylogs); got != packetCount {
		t.Fatalf("queued keylog count = %d, want %d", got, packetCount)
	}
}

func TestSessionPersistsBurstOnClose(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	ngWriter, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatalf("NewNgWriter() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pw := &Session{
		encoder:    ngWriter,
		sink:       writers.NewIOWriterAdapter(&output, "memory"),
		ctx:        ctx,
		ctxCancel:  cancel,
		queueReady: make(chan struct{}, 1),
		serveDone:  make(chan struct{}),
		logger:     lger.New(io.Discard, false),
	}
	go pw.run()

	const packetCount = 4096
	packet := make([]byte, 60)
	for i := 0; i < packetCount; i++ {
		if err := pw.WritePacket(packet, time.Unix(0, int64(i))); err != nil {
			t.Fatalf("WritePacket() packet %d error = %v", i, err)
		}
	}
	if err := pw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	reader, err := pcapgo.NewNgReader(bytes.NewReader(output.Bytes()), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader() error = %v", err)
	}
	var got int
	for {
		if _, _, err = reader.ReadPacketData(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("ReadPacketData() error = %v", err)
		}
		got++
	}
	if got != packetCount {
		t.Fatalf("persisted packet count = %d, want %d", got, packetCount)
	}
}

func TestSessionKeepsDSBBeforeChronologicalPackets(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	ngWriter, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatalf("NewNgWriter() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pw := &Session{
		encoder:    ngWriter,
		sink:       writers.NewIOWriterAdapter(&output, "memory"),
		ctx:        ctx,
		ctxCancel:  cancel,
		tcPackets:  []*TcPacket{},
		queueReady: make(chan struct{}, 1),
		serveDone:  make(chan struct{}),
		logger:     lger.New(io.Discard, false),
	}
	go pw.run()

	baseTime := time.Unix(100, 0)
	for _, timestamp := range []time.Time{baseTime.Add(2 * time.Second), baseTime.Add(time.Second)} {
		if err := pw.WritePacket(make([]byte, 60), timestamp); err != nil {
			t.Fatalf("WritePacket() error = %v", err)
		}
	}
	if err := pw.WriteKeyLog([]byte("CLIENT_TRAFFIC_SECRET_0 random client-secret\n")); err != nil {
		t.Fatalf("WriteKeyLog() error = %v", err)
	}
	if err := pw.WriteKeyLog([]byte("SERVER_TRAFFIC_SECRET_0 random server-secret\n")); err != nil {
		t.Fatalf("WriteKeyLog() error = %v", err)
	}

	if err := pw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	assertDSBsBeforePackets(t, output.Bytes(), 2)

	reader, err := pcapgo.NewNgReader(bytes.NewReader(output.Bytes()), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader() error = %v", err)
	}
	var packetTimes []time.Time
	for {
		_, captureInfo, readErr := reader.ReadPacketData()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			t.Fatalf("ReadPacketData() error = %v", readErr)
		}
		packetTimes = append(packetTimes, captureInfo.Timestamp)
	}
	if len(packetTimes) != 2 {
		t.Fatalf("packet count = %d, want 2", len(packetTimes))
	}
	if packetTimes[0].After(packetTimes[1]) {
		t.Fatalf("packet timestamps are out of order: %v then %v", packetTimes[0], packetTimes[1])
	}
}

func TestSessionTimedFlushDrainsPendingDSBBeforePackets(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	ngWriter, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatalf("NewNgWriter() error = %v", err)
	}

	pw := &Session{
		encoder: ngWriter,
		sink:    writers.NewIOWriterAdapter(&output, "memory"),
		tcPackets: []*TcPacket{{
			ci:   gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: 60, Length: 60},
			data: make([]byte, 60),
		}},
		pendingKeylogs: [][]byte{[]byte("CLIENT_TRAFFIC_SECRET_0 random client-secret\n")},
		logger:         lger.New(io.Discard, false),
	}

	if _, err := pw.savePacketBatch(); err != nil {
		t.Fatalf("savePacketBatch() error = %v", err)
	}
	assertDSBsBeforePackets(t, output.Bytes(), 1)
}

func TestSessionStartsDSBGracePeriodWithFirstPacket(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	ngWriter, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatalf("NewNgWriter() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pw := &Session{
		encoder:    ngWriter,
		sink:       writers.NewIOWriterAdapter(&output, "memory"),
		ctx:        ctx,
		ctxCancel:  cancel,
		tcPackets:  []*TcPacket{},
		queueReady: make(chan struct{}, 1),
		serveDone:  make(chan struct{}),
		logger:     lger.New(io.Discard, false),
	}

	const (
		flushInterval = 10 * time.Millisecond
		gracePeriod   = 80 * time.Millisecond
	)
	go pw.serve(flushInterval, gracePeriod)

	// Leave the capture idle beyond the grace period. The grace deadline must
	// still start when the first packet arrives, not when Serve starts.
	time.Sleep(2 * gracePeriod)
	if err := pw.WritePacket(make([]byte, 60), time.Unix(100, 0)); err != nil {
		t.Fatalf("WritePacket() error = %v", err)
	}
	if err := pw.WriteKeyLog([]byte("CLIENT_TRAFFIC_SECRET_0 random client-secret\n")); err != nil {
		t.Fatalf("WriteKeyLog() error = %v", err)
	}

	// Give an expired-at-start implementation enough time to flush the packet,
	// then enqueue the rest of the handshake secrets within the correct window.
	time.Sleep(3 * flushInterval)
	if err := pw.WriteKeyLog([]byte("SERVER_TRAFFIC_SECRET_0 random server-secret\n")); err != nil {
		t.Fatalf("WriteKeyLog() error = %v", err)
	}

	if err := pw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	assertDSBsBeforePackets(t, output.Bytes(), 2)
}

func TestSessionRestartsDSBGracePeriodForNextBatch(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	ngWriter, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatalf("NewNgWriter() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pw := &Session{
		encoder:    ngWriter,
		sink:       writers.NewIOWriterAdapter(&output, "memory"),
		ctx:        ctx,
		ctxCancel:  cancel,
		tcPackets:  []*TcPacket{},
		queueReady: make(chan struct{}, 1),
		serveDone:  make(chan struct{}),
		logger:     lger.New(io.Discard, false),
	}

	const (
		flushInterval = 20 * time.Millisecond
		gracePeriod   = 200 * time.Millisecond
	)
	go pw.serve(flushInterval, gracePeriod)

	writeTestPacket := func(timestamp time.Time) {
		t.Helper()
		if err := pw.WritePacket(make([]byte, 60), timestamp); err != nil {
			t.Fatalf("WritePacket() error = %v", err)
		}
	}

	writeTestPacket(time.Unix(100, 0))
	if err := pw.WriteKeyLog([]byte("CLIENT_RANDOM first-random first-secret\n")); err != nil {
		t.Fatalf("WriteKeyLog() error = %v", err)
	}

	// Let the first batch pass its grace deadline and flush before starting a
	// separate handshake in the next batch.
	time.Sleep(gracePeriod + 3*flushInterval)

	writeTestPacket(time.Unix(200, 0))
	// An implementation that keeps the first batch's expired deadline will
	// flush this packet on the next tick, before its secret arrives.
	time.Sleep(5 * flushInterval)
	if err := pw.WriteKeyLog([]byte("CLIENT_RANDOM second-random second-secret\n")); err != nil {
		t.Fatalf("WriteKeyLog() error = %v", err)
	}

	if err := pw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	assertDSBPrecedesEachPacketBatch(t, output.Bytes(), 2)
}

func assertDSBsBeforePackets(t *testing.T, data []byte, wantDSBs int) {
	t.Helper()

	blockTypes, err := parsePcapngBlockTypes(data)
	if err != nil {
		t.Fatalf("parsePcapngBlockTypes() error = %v", err)
	}
	const (
		dsbBlock = uint32(0x0000000a)
		epbBlock = uint32(0x00000006)
	)
	firstPacket := -1
	dsbCount := 0
	for index, blockType := range blockTypes {
		switch blockType {
		case dsbBlock:
			dsbCount++
			if firstPacket >= 0 {
				t.Fatalf("DSB at block %d appears after packet block %d", index, firstPacket)
			}
		case epbBlock:
			if firstPacket < 0 {
				firstPacket = index
			}
		}
	}
	if dsbCount != wantDSBs {
		t.Fatalf("DSB count = %d, want %d", dsbCount, wantDSBs)
	}
	if firstPacket < 0 {
		t.Fatal("pcapng contains no enhanced packet block")
	}
}

func assertDSBPrecedesEachPacketBatch(t *testing.T, data []byte, wantBatches int) {
	t.Helper()

	blockTypes, err := parsePcapngBlockTypes(data)
	if err != nil {
		t.Fatalf("parsePcapngBlockTypes() error = %v", err)
	}
	const (
		dsbBlock = uint32(0x0000000a)
		epbBlock = uint32(0x00000006)
	)
	var dsbIndexes []int
	var packetIndexes []int
	for index, blockType := range blockTypes {
		switch blockType {
		case dsbBlock:
			dsbIndexes = append(dsbIndexes, index)
		case epbBlock:
			packetIndexes = append(packetIndexes, index)
		}
	}
	if len(dsbIndexes) != wantBatches {
		t.Fatalf("DSB count = %d, want %d", len(dsbIndexes), wantBatches)
	}
	if len(packetIndexes) != wantBatches {
		t.Fatalf("packet count = %d, want %d", len(packetIndexes), wantBatches)
	}
	for batch := 0; batch < wantBatches; batch++ {
		if dsbIndexes[batch] > packetIndexes[batch] {
			t.Fatalf("batch %d DSB at block %d appears after packet block %d", batch+1, dsbIndexes[batch], packetIndexes[batch])
		}
		if batch > 0 && dsbIndexes[batch] < packetIndexes[batch-1] {
			t.Fatalf("batch %d DSB at block %d appears before prior packet block %d", batch+1, dsbIndexes[batch], packetIndexes[batch-1])
		}
	}
}

func parsePcapngBlockTypes(data []byte) ([]uint32, error) {
	var blockTypes []uint32
	for len(data) > 0 {
		if len(data) < 12 {
			return nil, fmt.Errorf("truncated block header: %d bytes", len(data))
		}
		blockLength := binary.LittleEndian.Uint32(data[4:8])
		if blockLength < 12 || blockLength%4 != 0 || uint64(blockLength) > uint64(len(data)) {
			return nil, fmt.Errorf("invalid block length %d", blockLength)
		}
		blockTypes = append(blockTypes, binary.LittleEndian.Uint32(data[:4]))
		data = data[blockLength:]
	}
	return blockTypes, nil
}

type failingSessionSink struct {
	fail      atomic.Bool
	writes    atomic.Int64
	root      error
	flushOnly bool
}

func (s *failingSessionSink) Name() string { return "test" }
func (s *failingSessionSink) Write(p []byte) (int, error) {
	s.writes.Add(1)
	if s.fail.Load() && !s.flushOnly {
		return 0, s.root
	}
	return len(p), nil
}
func (s *failingSessionSink) Flush() error {
	if s.fail.Load() && s.flushOnly {
		return s.root
	}
	return nil
}
func (s *failingSessionSink) Close() error { return nil }
func TestSessionStopsOnFirstFailure(t *testing.T) {
	for _, kind := range []string{"packet", "keylog", "flush"} {
		t.Run(kind, func(t *testing.T) {
			root := errors.New("test output failure")
			sink := &failingSessionSink{root: root, flushOnly: kind == "flush"}
			var logs bytes.Buffer
			s, err := NewLowLatencySession(sink, 65535, "lo", "", lger.New(&logs, true))
			if err != nil {
				t.Fatal(err)
			}
			sink.fail.Store(true)
			if kind == "keylog" {
				_ = s.WriteKeyLog([]byte("PRIVATE_KEYLOG\n"))
			} else {
				_ = s.WritePacket(make([]byte, 60), time.Now())
			}
			select {
			case <-s.serveDone:
			case <-time.After(time.Second):
				t.Fatal("background failure did not stop session")
			}
			writes := sink.writes.Load()
			var wg sync.WaitGroup
			for range 32 {
				wg.Go(func() {
					for range 100 {
						if !errors.Is(s.WritePacket(make([]byte, 60), time.Now()), root) || !errors.Is(s.WriteKeyLog([]byte("PRIVATE_KEYLOG\n")), root) {
							t.Error("lost terminal cause")
						}
						_ = s.Flush()
						_ = s.FlushKeylogs()
					}
					_ = s.Close()
				})
			}
			wg.Wait()
			if sink.writes.Load() != writes || !errors.Is(s.serveErr, root) || len(s.pendingPackets) != 0 || len(s.pendingKeylogs) != 0 || len(s.tcPackets) != 0 || s.queuedPacketBytes != 0 {
				t.Fatal("failed stream retained or retried output")
			}
			if logs.Len() != 0 {
				t.Fatal("session logged repeated or sensitive failures")
			}
		})
	}
}

func TestSubscriptionReordersAcrossBatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var output bytes.Buffer
		s, err := NewSubscriptionSession(writers.NewIOWriterAdapter(&output, "memory"), 65535, "lo", "", lger.New(io.Discard, false), 1024)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		synctest.Wait() // Start the timer before advancing the fake clock.
		write := func(timestamp int64, id byte) {
			t.Helper()
			if err := s.WritePacket([]byte{id}, time.Unix(timestamp, 0)); err != nil {
				t.Fatal(err)
			}
		}
		checkHeld := func(held int) {
			t.Helper()
			s.queueMu.Lock()
			defer s.queueMu.Unlock()
			if want := held * (128 + 1); s.bufferedBytes != want {
				t.Fatalf("buffered %d bytes, want %d", s.bufferedBytes, want)
			}
		}
		tick := func(held int) {
			t.Helper()
			time.Sleep(25 * time.Millisecond)
			synctest.Wait()
			checkHeld(held)
		}

		write(20, 'b')
		tick(1)
		write(10, 'a')
		write(30, 'c')
		if err := s.WriteKeyLog([]byte("CLIENT_RANDOM random secret\n")); err != nil {
			t.Fatal(err)
		}
		if err := s.FlushKeylogs(); err != nil {
			t.Fatal(err)
		}
		checkHeld(3)
		tick(1)
		tick(0) // An idle tick must release the tail.

		write(50, 'd')
		tick(1)
		write(50, 'e')
		write(70, 'g')
		tick(1) // Equal timestamps keep arrival order across ticks.
		write(60, 'f')
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		checkHeld(0)
		write(90, 'i')
		tick(1)
		write(80, 'h')
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		checkHeld(0)

		assertDSBsBeforePackets(t, output.Bytes(), 1)
		reader, err := pcapgo.NewNgReader(&output, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			t.Fatal(err)
		}
		for i, timestamp := range []int64{10, 20, 30, 50, 50, 60, 70, 80, 90} {
			data, ci, err := reader.ReadPacketData()
			if err != nil || !bytes.Equal(data, []byte{'a' + byte(i)}) || !ci.Timestamp.Equal(time.Unix(timestamp, 0)) {
				t.Fatalf("packet %d: data %q, timestamp %v, err %v", i, data, ci.Timestamp, err)
			}
		}
		if _, _, err := reader.ReadPacketData(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after the last packet, got %v", err)
		}
	})
}

func TestSubscriptionQueueLimitIncludesEncoderBatch(t *testing.T) {
	var output bytes.Buffer
	writer, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	session := &Session{encoder: writer, sink: writers.NewIOWriterAdapter(&output, "memory"), queueReady: make(chan struct{}, 1), maxBufferedBytes: 384}
	packet := make([]byte, 64)
	for range 2 {
		if err := session.WritePacket(packet, time.Unix(100, 0)); err != nil {
			t.Fatal(err)
		}
	}
	if err := session.WritePacket(packet, time.Unix(100, 0)); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("unbounded pending queue: %v", err)
	}
	session.tcPackets, _ = session.takePendingData()
	if err := session.WriteKeyLog([]byte("secret\n")); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("encoder batch lost its reservation: %v", err)
	}
	if _, err := session.savePcapng(); err != nil {
		t.Fatal(err)
	}
	session.tcPackets = nil
	if err := session.WriteKeyLog([]byte("secret\n")); err != nil {
		t.Fatal(err)
	}
	if err := session.flushQueuedKeylogs(); err != nil {
		t.Fatal(err)
	}
	if session.bufferedBytes != 0 {
		t.Fatalf("reservation retained after encoding: %d", session.bufferedBytes)
	}
}

// stallingSink blocks every Write once armed until release is closed, standing
// in for a FIFO/TCP reader or decryption consumer that stopped reading.
type stallingSink struct {
	mu      sync.Mutex
	data    bytes.Buffer
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func newStallingSink() *stallingSink {
	return &stallingSink{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (s *stallingSink) Name() string { return "stalling" }
func (s *stallingSink) Write(p []byte) (int, error) {
	if s.armed.Load() {
		select {
		case s.entered <- struct{}{}:
		default:
		}
		<-s.release
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Write(p)
}
func (s *stallingSink) Flush() error { return nil }
func (s *stallingSink) Close() error { return nil }
func (s *stallingSink) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.data.Bytes())
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func countPcapngBlocks(t *testing.T, data []byte) (packets, dsbs int) {
	t.Helper()
	blockTypes, err := parsePcapngBlockTypes(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, blockType := range blockTypes {
		switch blockType {
		case 0x00000006:
			packets++
		case 0x0000000a:
			dsbs++
		}
	}
	return packets, dsbs
}

func setCaptureQueueBytes(s *Session, limit int) {
	s.queueMu.Lock()
	s.captureQueueBytes = limit
	s.queueMu.Unlock()
}

func TestCaptureSessionsUseBoundedQueue(t *testing.T) {
	sink := writers.NewIOWriterAdapter(&bytes.Buffer{}, "memory")
	logger := lger.New(io.Discard, false)
	local, err := NewSession(sink, 65535, "lo", "", logger)
	if err != nil {
		t.Fatal(err)
	}
	lowLatency, err := NewLowLatencySession(sink, 65535, "lo", "", logger)
	if err != nil {
		t.Fatal(err)
	}
	subscription, err := NewSubscriptionSession(sink, 65535, "lo", "", logger, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	if local.captureQueueBytes != defaultCaptureQueueBytes || lowLatency.captureQueueBytes != defaultCaptureQueueBytes {
		t.Fatal("local capture session queue is unbounded")
	}
	if subscription.captureQueueBytes != 0 {
		t.Fatal("subscription session must keep its strict ErrQueueFull bound")
	}
	for _, s := range []*Session{local, lowLatency, subscription} {
		_ = s.Close()
	}
}

// A consumer that stops reading must not make the session retain packets
// without limit. New packets are dropped and counted, DSBs are still
// accepted, and the accounting returns to zero once the sink drains.
func TestCaptureSessionDropsPacketsWhenSinkStalls(t *testing.T) {
	sink := newStallingSink()
	var logs syncBuffer
	s, err := NewLowLatencySession(sink, 65535, "lo", "", lger.NewFromZerolog(zerolog.New(&logs)))
	if err != nil {
		t.Fatal(err)
	}
	const packetSize = 64
	const charge = packetSize + packetOverhead
	const capacity = 50
	setCaptureQueueBytes(s, capacity*charge+charge/2)

	sink.armed.Store(true)
	if err := s.WritePacket(make([]byte, packetSize), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	<-sink.entered // the run loop is now blocked in the sink with an empty queue

	const producers, perProducer = 8, 100
	start := time.Now()
	var wg sync.WaitGroup
	for p := range producers {
		wg.Go(func() {
			packet := make([]byte, packetSize)
			for i := range perProducer {
				if err := s.WritePacket(packet, time.Unix(2, int64(p*perProducer+i))); err != nil {
					t.Errorf("WritePacket on a full queue = %v, want a silent drop", err)
					return
				}
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	if err := s.WriteKeyLog([]byte("CLIENT_RANDOM 00 11\n")); err != nil {
		t.Fatalf("WriteKeyLog on a full packet queue = %v; DSBs must not be dropped", err)
	}

	s.queueMu.Lock()
	queued, pending := s.queuedPacketBytes, len(s.pendingPackets)
	s.queueMu.Unlock()
	if queued > s.captureQueueBytes || pending != capacity {
		t.Fatalf("stalled queue holds %d packets / %d bytes, want %d packets within %d bytes", pending, queued, capacity, s.captureQueueBytes)
	}
	const offered = producers * perProducer
	if got := s.DroppedPackets(); got != offered-capacity {
		t.Fatalf("DroppedPackets() = %d, want %d", got, offered-capacity)
	}
	warnings := strings.Count(logs.String(), "pcapng packet queue full")
	if warnings < 1 || warnings > 1+int(elapsed/dropLogInterval) {
		t.Fatalf("queue-full warning logged %d times in %v; want one per %v", warnings, elapsed, dropLogInterval)
	}

	close(sink.release)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	packets, dsbs := countPcapngBlocks(t, sink.Bytes())
	if packets != 1+capacity || dsbs != 1 {
		t.Fatalf("pcapng holds %d packets and %d DSBs, want %d and 1", packets, dsbs, 1+capacity)
	}
	if s.queuedPacketBytes != 0 {
		t.Fatalf("queue accounting leaked %d bytes", s.queuedPacketBytes)
	}
	if !strings.Contains(logs.String(), "pcapng capture is incomplete") || !strings.Contains(logs.String(), fmt.Sprintf(`"total_dropped":%d`, offered-capacity)) {
		t.Fatalf("Close did not report the dropped packets: %s", logs.String())
	}
}

// The default session holds packets for the DSB grace period. Those held
// packets count against the bound, and a drained queue accepts packets again.
func TestCaptureSessionBoundIncludesGracePeriodBatch(t *testing.T) {
	var output bytes.Buffer
	s, err := NewSession(writers.NewIOWriterAdapter(&output, "memory"), 65535, "lo", "", lger.New(io.Discard, false))
	if err != nil {
		t.Fatal(err)
	}
	const packetSize = 100
	const capacity = 20
	setCaptureQueueBytes(s, capacity*(packetSize+packetOverhead))
	packet := make([]byte, packetSize)
	for i := range capacity + 5 {
		if err := s.WritePacket(packet, time.Unix(3, int64(i))); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.DroppedPackets(); got != 5 {
		t.Fatalf("DroppedPackets() = %d, want 5", got)
	}
	// Flush encodes the held batch and releases its charge.
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := s.WritePacket(packet, time.Unix(4, 0)); err != nil {
		t.Fatal(err)
	}
	if got := s.DroppedPackets(); got != 5 {
		t.Fatalf("drained queue still dropped packets: %d", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if packets, _ := countPcapngBlocks(t, output.Bytes()); packets != capacity+1 {
		t.Fatalf("pcapng holds %d packets, want %d", packets, capacity+1)
	}
}
