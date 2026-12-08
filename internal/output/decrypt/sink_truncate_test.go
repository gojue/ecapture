// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package decrypt

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/gojue/ecapture_decryptor/types"

	"github.com/gojue/ecapture/v2/internal/domain"
)

func TestTruncatePacket(t *testing.T) {
	data := []byte("HTTP/1.1 200 OK\r\n\r\nsynthetic response")
	packet := formatTestPacket("http/1.1", "response", data)
	if got := truncatePacket(packet, 0); got != packet {
		t.Fatal("zero limit must return the packet unchanged")
	}
	if got := truncatePacket(packet, uint64(len(data))); got != packet {
		t.Fatal("a limit equal to the length must return the packet unchanged")
	}
	got := truncatePacket(packet, 8)
	if got == packet || string(got.Data) != "HTTP/1.1" {
		t.Fatalf("truncated data = %q", got.Data)
	}
	if !bytes.Equal(packet.Data, data) {
		t.Fatal("truncation modified the SDK-owned packet")
	}
	if got.SrcIP != packet.SrcIP || got.PID != packet.PID || !got.Timestamp.Equal(packet.Timestamp) {
		t.Fatal("truncation lost packet metadata")
	}
}

func TestSinkTruncatesFormattedPayloadAndKeepsOriginalLength(t *testing.T) {
	data := []byte("HTTP/1.1 200 OK\r\n\r\nsynthetic response body")
	for _, structured := range []bool{false, true} {
		name := "http"
		if structured {
			name = "structured"
		}
		t.Run(name, func(t *testing.T) {
			packet := formatTestPacket("http/1.1", "response", data)
			if structured {
				packet.Metadata["kind"] = "datagram"
			}
			publisher := &typedOnlyPublisher{events: make(chan domain.CapturedEventEnvelope, 1)}
			sink, err := newSink(context.Background(), nil, "", "", nil, []domain.CapturedEventSink{publisher}, true, types.DecryptOptions{},
				func(_ context.Context, input io.ReadCloser, emit func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
					if _, err := io.Copy(io.Discard, input); err != nil {
						return err
					}
					return emit(packet)
				})
			if err != nil {
				t.Fatal(err)
			}
			sink.SetTruncateSize(15)
			if _, err = sink.Write([]byte("synthetic pcapng input")); err != nil {
				t.Fatal(err)
			}
			if err = sink.Close(); err != nil {
				t.Fatal(err)
			}
			event := <-publisher.events
			want, err := formatMessage(truncatePacket(packet, 15))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(event.Payload, want) {
				t.Fatalf("payload = %q, want %q", event.Payload, want)
			}
			if bytes.Contains(event.Payload, []byte("synthetic response")) {
				t.Fatal("payload beyond the limit was emitted")
			}
			if !structured && event.OriginalLength != uint32(len(data)) {
				t.Fatalf("OriginalLength = %d, want untruncated %d", event.OriginalLength, len(data))
			}
			if !bytes.Equal(packet.Data, data) {
				t.Fatal("truncation modified the SDK-owned packet")
			}
		})
	}
}
