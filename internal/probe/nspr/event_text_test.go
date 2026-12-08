// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nspr

import (
	"context"
	"strings"
	"testing"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

func newPayloadEvent(payload string) *TLSDataEvent {
	e := &TLSDataEvent{DataType: DataTypeWrite, PID: 1, TID: 2, Timestamp: 1}
	copy(e.Comm[:], "firefox")
	copy(e.Data[:], payload)
	e.DataLen = int32(len(payload))
	return e
}

func TestTLSDataEventStringIncludesPayload(t *testing.T) {
	e := newPayloadEvent("GET / HTTP/1.1")
	s := e.String()
	for _, want := range []string{"PID:1 TID:2 Comm:firefox WRITE (14 bytes):\n", "GET / HTTP/1.1"} {
		if !strings.Contains(s, want) {
			t.Fatalf("String() missing %q: %q", want, s)
		}
	}
	h := e.StringHex()
	for _, want := range []string{"WRITE (14 bytes, hex):\n", "474554202f20485454502f312e31"} {
		if !strings.Contains(h, want) {
			t.Fatalf("StringHex() missing %q: %q", want, h)
		}
	}
	read := newPayloadEvent("x")
	read.DataType = DataTypeRead
	if !strings.Contains(read.String(), " READ (1 bytes):\nx") {
		t.Fatalf("read direction not rendered: %q", read.String())
	}
}

func TestTLSDataEventStringHandlesInvalidLength(t *testing.T) {
	e := newPayloadEvent("abc")
	e.DataLen = -1
	if s := e.String(); !strings.HasSuffix(s, "(-1 bytes):\n") {
		t.Fatalf("negative DataLen must render no payload: %q", s)
	}
	e.DataLen = MaxDataSize + 1
	if got := len(e.String()); got < MaxDataSize {
		t.Fatalf("oversized DataLen must render the bounded buffer, got %d bytes", got)
	}
}

type recordingSink struct{ last domain.CapturedEventEnvelope }

func (r *recordingSink) PublishEvent(_ context.Context, e domain.CapturedEventEnvelope) error {
	r.last = e
	return nil
}
func (r *recordingSink) Name() string { return "recording" }
func (r *recordingSink) Close() error { return nil }

// Text-mode typed outputs (JSON Lines and Protobuf v2) carry String() as the
// TEXT payload, so the plaintext must be part of it.
func TestTLSDataEventTextPublisherPayloadIncludesPlaintext(t *testing.T) {
	sink := &recordingSink{}
	h, err := handlers.NewPublisherHandler(sink, domain.CaptureFormatText, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(newPayloadEvent("GET /secret HTTP/1.1")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sink.last.Payload), "GET /secret HTTP/1.1") {
		t.Fatalf("TEXT payload lacks plaintext: %q", sink.last.Payload)
	}
}
