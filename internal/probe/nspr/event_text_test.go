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
	const payload = "read\r\n\x00data"
	e := newPayloadEvent(payload + "stale")
	e.DataLen = int32(len(payload))
	for dataType, direction := range map[int64]string{DataTypeWrite: "write", DataTypeRead: "read"} {
		e.DataType = dataType
		got := e.String()
		if !strings.HasSuffix(got, "Direction: "+direction+", DataLen: 11}\n"+payload) {
			t.Fatalf("unexpected %s output: %q", direction, got)
		}
		if got := e.StringHex(); !strings.HasSuffix(got, "Data(hex): 726561640d0a0064617461}") {
			t.Fatalf("unexpected hex output: %q", got)
		}
	}
}

func TestTLSDataEventStringHandlesInvalidLength(t *testing.T) {
	e := newPayloadEvent("abc")
	e.DataLen = -1
	if got := e.String(); !strings.HasSuffix(got, "DataLen: -1}\n") {
		t.Fatalf("negative length exposed data: %q", got)
	}
	e.DataLen = MaxDataSize + 1
	if _, payload, ok := strings.Cut(e.String(), "\n"); !ok || len(payload) != MaxDataSize {
		t.Fatalf("oversized length rendered %d payload bytes", len(payload))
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
