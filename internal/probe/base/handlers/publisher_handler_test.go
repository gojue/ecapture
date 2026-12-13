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

package handlers

import (
	"context"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/pkg/util/clock"
)

type recordingEventPublisher struct {
	mu         sync.Mutex
	events     []domain.CapturedEventEnvelope
	closeCalls int
}

func (p *recordingEventPublisher) PublishEvent(_ context.Context, event domain.CapturedEventEnvelope) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	event.Payload = append([]byte(nil), event.Payload...)
	p.events = append(p.events, event)
	return nil
}

func (p *recordingEventPublisher) Name() string { return "recording" }

func (p *recordingEventPublisher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeCalls++
	return nil
}

func (p *recordingEventPublisher) last(t *testing.T) domain.CapturedEventEnvelope {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.events) == 0 {
		t.Fatal("publisher received no events")
	}
	return p.events[len(p.events)-1]
}

func TestPublisherHandlerRoutesTypedFormats(t *testing.T) {
	tests := []struct {
		name        string
		format      domain.CaptureFormat
		event       domain.Event
		sensitivity domain.Sensitivity
		payload     []byte
	}{
		{
			name:        "text",
			format:      domain.CaptureFormatText,
			event:       &mockTLSDataEvent{pid: 42, comm: "curl", data: []byte("captured-payload"), dataLen: 16, timestamp: 123, isRead: true},
			sensitivity: domain.SensitivityNormal,
			payload:     []byte((&mockTLSDataEvent{pid: 42, comm: "curl", data: []byte("captured-payload"), dataLen: 16, timestamp: 123, isRead: true}).String()),
		},
		{
			name:        "keylog",
			format:      domain.CaptureFormatKeylog,
			event:       &mockMasterSecretEvent{version: 0x0303, clientRandom: make([]byte, 32), masterKey: make([]byte, 48)},
			sensitivity: domain.SensitivitySensitive,
		},
		{
			name:        "pcapng packet row",
			format:      domain.CaptureFormatPcapng,
			event:       &mockPacketEvent{timestamp: 456, packetData: []byte{1, 2, 3}, packetLen: 3, srcIP: "127.0.0.1", dstIP: "127.0.0.2", srcPort: 1234, dstPort: 443},
			sensitivity: domain.SensitivitySensitive,
			payload:     []byte{1, 2, 3},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			publisher := &recordingEventPublisher{}
			handler, err := NewPublisherHandler(publisher, test.format, false)
			if err != nil {
				t.Fatal(err)
			}
			if !handler.Supports(test.event) {
				t.Fatalf("handler does not support %T", test.event)
			}
			if err = handler.Handle(test.event); err != nil {
				t.Fatal(err)
			}
			envelope := publisher.last(t)
			if envelope.DomainEvent != test.event {
				t.Fatal("publisher did not receive the original domain event")
			}
			if envelope.Format != test.format || envelope.Sensitivity != test.sensitivity {
				t.Fatalf("metadata = (%s, %s)", envelope.Format, envelope.Sensitivity)
			}
			if test.payload != nil && string(envelope.Payload) != string(test.payload) {
				t.Fatalf("payload = %q, want %q", envelope.Payload, test.payload)
			}
			if err = handler.Close(); err != nil {
				t.Fatal(err)
			}
			if publisher.closeCalls != 0 {
				t.Fatal("borrowed publisher was closed by handler")
			}
		})
	}
}

func TestPcapPublisherDoesNotPublishDSBSecretEvents(t *testing.T) {
	publisher := &recordingEventPublisher{}
	handler, err := NewPublisherHandler(publisher, domain.CaptureFormatPcapng, false)
	if err != nil {
		t.Fatal(err)
	}
	secret := &mockMasterSecretEvent{version: 0x0303}
	if handler.Supports(secret) {
		t.Fatal("pcapng publisher must not publish DSB-only secret events")
	}
	if err = handler.Handle(secret); err == nil {
		t.Fatal("direct Handle should reject a DSB-only secret event")
	}
}

// MySQL and other non-TLS events expose GetPID rather than GetPid.
type widePIDEvent struct {
	domain.Event
	pid uint64
}

func (e *widePIDEvent) GetPID() uint64  { return e.pid }
func (e *widePIDEvent) GetComm() string { return "mysqld" }

func TestPublisherHandlerPreservesWidePID(t *testing.T) {
	publisher := &recordingEventPublisher{}
	handler, err := NewPublisherHandler(publisher, domain.CaptureFormatText, false)
	if err != nil {
		t.Fatal(err)
	}
	event := &widePIDEvent{Event: &mockTLSDataEvent{data: []byte("query")}, pid: 1<<32 + 42}
	if err := handler.Handle(event); err != nil {
		t.Fatal(err)
	}
	envelope := publisher.last(t)
	if envelope.PID != event.pid || envelope.ProcessName != "mysqld" {
		t.Fatalf("process metadata lost: PID=%d name=%q", envelope.PID, envelope.ProcessName)
	}
}

func TestTextPublisherUsesFormattedPayloadEvenWhenRawBytesExist(t *testing.T) {
	event := &mockTLSDataEvent{pid: 42, comm: "curl", data: []byte("payload"), dataLen: 7}
	publisher := &recordingEventPublisher{}
	handler, err := NewPublisherHandler(publisher, domain.CaptureFormatText, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := handler.Handle(event); err != nil {
		t.Fatal(err)
	}
	envelope := publisher.last(t)
	if string(envelope.Payload) != event.StringHex() || envelope.OriginalLength != 7 {
		t.Fatalf("formatted payload or original byte length lost: %#v", envelope)
	}
}

type monotonicTextEvent struct{ *mockTLSDataEvent }

func (e *monotonicTextEvent) WallTime() time.Time {
	return clock.MonoToWall(e.timestamp)
}

func TestPublisherHandlerPreservesCaptureTime(t *testing.T) {
	publisher := &recordingEventPublisher{}
	handler, err := NewPublisherHandler(publisher, domain.CaptureFormatText, false)
	if err != nil {
		t.Fatal(err)
	}
	const delay = 5 * time.Second
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		t.Fatal(err)
	}
	if mono.Nano() <= int64(delay) {
		t.Skip("shorter uptime than the simulated dispatch delay")
	}
	want := time.Now().Add(-delay)
	event := &monotonicTextEvent{&mockTLSDataEvent{timestamp: uint64(mono.Nano() - int64(delay))}}
	if err := handler.Handle(event); err != nil {
		t.Fatal(err)
	}
	if got := publisher.last(t).Timestamp; got.Sub(want).Abs() > time.Second {
		t.Fatalf("converted capture time = %v, want near %v", got, want)
	}

	// A plain GetTimestamp() uint64 already carries Unix nanoseconds.
	if err := handler.Handle(&mockTLSDataEvent{timestamp: uint64(want.UnixNano())}); err != nil {
		t.Fatal(err)
	}
	if got := publisher.last(t).Timestamp; !got.Equal(want) {
		t.Fatalf("Unix capture time = %v, want %v", got, want)
	}
}
