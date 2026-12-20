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

package decrypt

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	decryptor "github.com/gojue/ecapture_decryptor"
	sdkcrypto "github.com/gojue/ecapture_decryptor/crypto"
	"github.com/gojue/ecapture_decryptor/types"

	"github.com/gojue/ecapture/v2/internal/domain"
	captureerrors "github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/logger"
	"github.com/gojue/ecapture/v2/internal/output/pcapng"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

func TestMessageEnvelopePreservesProcessAndRepresentation(t *testing.T) {
	for _, structured := range []bool{false, true} {
		packet := formatTestPacket("http/3", "response", []byte{0, 0xff, 'A'})
		packet.ProcessArgs = &types.ProcessArgs{Data: append([]byte("demo\x00--label\x00"), bytes.Repeat([]byte("x"), 243)...), Truncated: true}
		packet.Metadata["stream_id"] = uint64(0)
		packet.Metadata["tls"] = map[string]string{"version": "TLS 1.3", "ja3": "client-fingerprint"}
		if structured {
			packet.Metadata["kind"] = "datagram"
		}
		formatted, err := formatMessage(packet)
		if err != nil {
			t.Fatal(err)
		}
		envelope := messageEnvelope(packet, formatted, 7)
		if envelope.PID != 17 || envelope.ProcessName != "client" || envelope.StreamID != "0" {
			t.Fatalf("lost process or zero stream metadata: PID=%d name=%q stream=%q", envelope.PID, envelope.ProcessName, envelope.StreamID)
		}
		if !bytes.Equal(envelope.ProcessArgs, packet.ProcessArgs.Data) || !envelope.ProcessArgsTruncated {
			t.Fatal("lost captured argv or truncation metadata")
		}
		packet.ProcessArgs.Data[0] = '!'
		if envelope.ProcessArgs[0] != 'd' {
			t.Fatal("captured argv aliases SDK memory")
		}
		if envelope.UUID != packet.ConnectionID() || envelope.Direction != "response" || envelope.Sequence != 7 ||
			envelope.Format != domain.CaptureFormatText || envelope.Sensitivity != domain.SensitivitySensitive {
			t.Fatal("captured metadata changed")
		}
		originalLength := len(packet.Data)
		if structured {
			originalLength = len(formatted)
		}
		if !bytes.Equal(envelope.Payload, formatted) || envelope.OriginalLength != uint32(originalLength) {
			t.Fatal("captured representation changed")
		}
		if envelope.TLS["version"] != "TLS 1.3" {
			t.Fatal("TLS metadata lost")
		}
		packet.Metadata["tls"].(map[string]string)["version"] = "changed"
		if envelope.TLS["version"] != "TLS 1.3" {
			t.Fatal("TLS metadata aliases SDK state")
		}
		original := append([]byte(nil), envelope.Payload...)
		packet.Data[0] = 1
		formatted[0] = '!'
		if !bytes.Equal(envelope.Payload, original) {
			t.Fatal("published payload aliases SDK memory")
		}
	}
	packet := formatTestPacket("http/1.1", "request", nil)
	packet.PID = -1
	packet.PName = ""
	if envelope := messageEnvelope(packet, nil, 1); envelope.PID != 0 || envelope.ProcessName != "" {
		t.Fatal("unknown process must remain unknown")
	}
}

func TestFormatMessageRaw(t *testing.T) {
	for _, test := range []struct {
		name, protocol, direction string
		data                      []byte
		metadata                  map[string]any
		wantFields                []string
	}{
		{
			name: "tls_binary_request", protocol: "tls", direction: "request",
			data:     []byte{0, 0xff, '\r', '\n', 0x80, 'A'},
			metadata: map[string]any{"kind": "stream_chunk", "offset": uint64(0), "end": false},
			wantFields: []string{"tls client_to_server 192.0.2.1:43210 -> 192.0.2.2:443",
				"kind=stream_chunk offset=0 end=false length=6 encoding=hex"},
		},
		{
			name: "quic_response_final_chunk", protocol: "quic", direction: "response",
			data: []byte{0xfe, 0, '\n'},
			metadata: map[string]any{"kind": "stream_chunk", "offset": uint64(4294967297),
				"end": true, "stream_id": uint64(4294967300)},
			wantFields: []string{"quic server_to_client 192.0.2.2:443 -> 192.0.2.1:43210",
				"kind=stream_chunk offset=4294967297 end=true length=3 encoding=hex stream=4294967300"},
		},
		{
			name: "empty_end", protocol: "tls", direction: "response",
			metadata:   map[string]any{"kind": "stream_end", "offset": uint64(6), "end": true},
			wantFields: []string{"tls server_to_client", "kind=stream_end offset=6 end=true length=0 encoding=hex"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet := formatTestPacket(test.protocol, test.direction, test.data)
			packet.Metadata = test.metadata
			output, err := formatMessage(packet)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(output), "\n")
			if len(lines) != 4 || lines[2] != "" || lines[3] != "" {
				t.Fatalf("raw output framing = %q", lines)
			}
			if !strings.HasPrefix(lines[0], "[2026-11-04T12:00:00.123456789Z] ") ||
				!strings.Contains(lines[0], "pid=17 pname=\"client\" connection=\"192.0.2.1:43210--192.0.2.2:443/"+packet.Transport+"#2\"") {
				t.Fatalf("missing timestamp, process or connection: %s", lines[0])
			}
			for _, field := range test.wantFields {
				if !strings.Contains(lines[0], field) {
					t.Errorf("header %q does not contain %q", lines[0], field)
				}
			}
			decoded, err := hex.DecodeString(lines[1])
			if err != nil || !bytes.Equal(decoded, test.data) {
				t.Fatalf("raw payload did not round-trip: got %x, err %v", decoded, err)
			}
			if _, ok := test.metadata["stream_id"]; !ok && strings.Contains(lines[0], " stream=") {
				t.Fatalf("TLS output unexpectedly has stream ID: %s", lines[0])
			}
		})
	}
}

func TestFormatMessageHTTP(t *testing.T) {
	for _, test := range []struct {
		name, direction, data string
		metadata              map[string]any
		want                  string
	}{
		{
			name: "host", direction: "request", data: "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
			metadata: map[string]any{"host": "example.test", "authority": "ignored.test"},
			want:     "request 192.0.2.1:43210 -> 192.0.2.2:443 host=\"example.test\" domain_source=\"Host\"",
		},
		{
			name: "authority", direction: "request", data: "body",
			metadata: map[string]any{"authority": "example.test", "stream_id": uint32(3)},
			want:     "request 192.0.2.1:43210 -> 192.0.2.2:443 host=\"example.test\" domain_source=\":authority\"",
		},
		{
			name: "response_server_fallback", direction: "response",
			want: "response 192.0.2.2:443 -> 192.0.2.1:43210 host=\"192.0.2.2\" domain_source=\"server_ip\"",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet := formatTestPacket("http/1.1", test.direction, []byte(test.data))
			packet.Metadata = test.metadata
			want := "[2026-11-04T12:00:00.123456789Z] http/1.1 " + test.want +
				" pid=17 pname=\"client\" connection=\"192.0.2.1:43210--192.0.2.2:443/tcp#2\""
			if test.name == "authority" {
				want += " stream=3"
			}
			want += "\n" + test.data
			if !strings.HasSuffix(test.data, "\n") {
				want += "\n"
			}
			want += "\n"
			output, err := formatMessage(packet)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(output); got != want {
				t.Fatalf("HTTP output = %q, want %q", got, want)
			}
		})
	}
}

func TestFormatMessageStructuredMetadata(t *testing.T) {
	for _, test := range []struct {
		name     string
		metadata map[string]any
	}{
		{"headers", map[string]any{"kind": "headers", "headers": map[string][]string{"content-type": {"text/event-stream"}}, "request_id": uint64(1)}},
		{"trailers", map[string]any{"kind": "trailers", "trailers": map[string][]string{"grpc-status": {"0"}}}},
		{"empty_datagram", map[string]any{"kind": "datagram", "encryption_level": "0rtt", "early_data": "rejected"}},
		{"dtls_record", map[string]any{"kind": "datagram", "epoch": uint16(1), "sequence": uint64(281474976710655)}},
		{"inner_tls", map[string]any{"tls_depth": 1, "parent_tls_depth": 0, "upgrade_protocol": "https-connect"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet := formatTestPacket("quic", "response", nil)
			packet.Metadata = test.metadata
			output, err := formatMessage(packet)
			if err != nil {
				t.Fatal(err)
			}
			header, payload, _ := strings.Cut(string(output), "\n")
			if payload != "\n\n" || !strings.Contains(header, "length=0 encoding=hex") {
				t.Fatalf("empty event was lost: %q", output)
			}
			if strings.Contains(header, " offset=") || strings.Contains(header, " end=") || strings.Contains(header, " stream=") {
				t.Fatalf("invented stream metadata: %s", header)
			}
			_, metadata, ok := strings.Cut(header, " metadata=")
			if !ok || !json.Valid([]byte(metadata)) {
				t.Fatalf("missing JSON metadata: %s", header)
			}
			want, err := json.Marshal(test.metadata)
			if err != nil || metadata != string(want) {
				t.Fatalf("metadata changed: got %s, want %s, err %v", metadata, want, err)
			}
		})
	}
}

func TestSinkInvalidOptionsLeaveFilesUntouched(t *testing.T) {
	events, pcap := filepath.Join(t.TempDir(), "events.log"), filepath.Join(t.TempDir(), "capture.pcapng")
	for _, path := range []string{events, pcap} {
		if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if sink, err := NewSink(events, pcap, nil, nil, types.DecryptOptions{RawChunks: true, HTTPEvents: true}); err == nil || sink != nil {
		t.Fatalf("invalid options accepted: %v, %v", sink, err)
	}
	for _, path := range []string{events, pcap} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "existing" {
			t.Fatalf("invalid options modified destination: %q, %v", data, err)
		}
	}
}

type typedOnlyPublisher struct {
	events  chan domain.CapturedEventEnvelope
	err     error
	entered chan struct{}
	aborted chan struct{}
	once    sync.Once
	closed  atomic.Bool
}

func (p *typedOnlyPublisher) PublishEvent(_ context.Context, event domain.CapturedEventEnvelope) error {
	if p.entered != nil {
		close(p.entered)
		<-p.aborted
	}
	if p.events != nil {
		p.events <- event
	}
	return p.err
}
func (p *typedOnlyPublisher) Name() string { return "typed-only" }
func (p *typedOnlyPublisher) Close() error {
	p.closed.Store(true)
	return nil
}
func (p *typedOnlyPublisher) Abort() {
	if p.aborted != nil {
		p.once.Do(func() { close(p.aborted) })
	}
}

func TestSinkTypedOnlyPreservesMessagesAndPcapCopy(t *testing.T) {
	for _, structured := range []bool{false, true} {
		name := "http"
		if structured {
			name = "structured"
		}
		t.Run(name, func(t *testing.T) {
			packet := formatTestPacket("http/1.1", "response", []byte("HTTP/1.1 200 OK\r\n\r\nsynthetic response"))
			if structured {
				packet.Metadata["kind"] = "datagram"
			}
			publisher := &typedOnlyPublisher{events: make(chan domain.CapturedEventEnvelope, 1)}
			pcapPath := filepath.Join(t.TempDir(), "capture.pcapng")
			sink, err := newSink(context.Background(), nil, "", pcapPath, nil, []domain.CapturedEventSink{publisher}, true, types.DecryptOptions{},
				func(_ context.Context, input io.ReadCloser, emit func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
					if _, err := io.Copy(io.Discard, input); err != nil {
						return err
					}
					// Final reconstructed messages must still be delivered while closing.
					return emit(packet)
				})
			if err != nil {
				t.Fatal(err)
			}
			if sink.plainSink != nil {
				t.Fatal("typed-only output opened the default stdout sink")
			}
			input := []byte("synthetic pcapng input")
			if _, err = sink.Write(input); err != nil {
				t.Fatal(err)
			}
			if err = sink.Close(); err != nil {
				t.Fatal(err)
			}
			if err = sink.Close(); err != nil {
				t.Fatal(err)
			}
			if publisher.closed.Load() {
				t.Fatal("decryption closed a borrowed typed publisher")
			}
			select {
			case event := <-publisher.events:
				want, err := formatMessage(packet)
				if err != nil {
					t.Fatal(err)
				}
				originalLength := len(packet.Data)
				if structured {
					originalLength = len(want)
				}
				if !bytes.Equal(event.Payload, want) || event.OriginalLength != uint32(originalLength) || event.Sequence != 1 || event.PID != 17 {
					t.Fatal("typed-only output changed the captured message or metadata")
				}
			default:
				t.Fatal("typed-only output lost the final reconstructed message")
			}
			copied, err := os.ReadFile(pcapPath)
			if err != nil || !bytes.Equal(copied, input) {
				t.Fatalf("optional pcapng copy changed: %v", err)
			}
		})
	}
}

func TestSinkTypedOnlyRejectsMissingPublisherBeforeOpeningFiles(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "capture.pcapng")
	if err := os.WriteFile(pcapPath, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	sink, err := newSink(context.Background(), nil, "", pcapPath, nil, nil, true, types.DecryptOptions{}, decryptor.DecryptPcapngStreamWithOptions)
	if err == nil || sink != nil {
		t.Fatal("typed-only output without a publisher was accepted")
	}
	data, err := os.ReadFile(pcapPath)
	if err != nil || string(data) != "existing" {
		t.Fatal("invalid typed-only output modified its optional artifact")
	}
}

func TestSinkTypedOnlyPublisherFailureIsTerminal(t *testing.T) {
	root := errors.New("publisher failed")
	publisher := &typedOnlyPublisher{err: root}
	failures := make(chan error, 1)
	sink, err := newSink(context.Background(), func(err error) { failures <- err }, "", "", nil, []domain.CapturedEventSink{publisher}, true, types.DecryptOptions{},
		func(_ context.Context, _ io.ReadCloser, emit func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
			return emit(formatTestPacket("http/1.1", "response", []byte("synthetic response")))
		})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case failure := <-failures:
		if !captureerrors.IsPipelineError(failure) || !errors.Is(failure, root) {
			t.Fatal("typed-only publisher failure lost its terminal cause")
		}
	case <-time.After(time.Second):
		t.Fatal("typed-only publisher failure did not stop decryption")
	}
	if err = sink.Close(); !errors.Is(err, root) {
		t.Fatalf("typed-only close lost its publisher error: %v", err)
	}
	if publisher.closed.Load() {
		t.Fatal("failed decryption closed a borrowed publisher")
	}
}

func TestSinkPublisherFailureDoesNotSkipOtherDestinations(t *testing.T) {
	firstError, lastError := errors.New("first publisher failed"), errors.New("last publisher failed")
	publishers := []*typedOnlyPublisher{
		{events: make(chan domain.CapturedEventEnvelope, 1), err: firstError},
		{events: make(chan domain.CapturedEventEnvelope, 1)},
		{events: make(chan domain.CapturedEventEnvelope, 1), err: lastError},
	}
	packet := formatTestPacket("http/1.1", "response", []byte("synthetic response"))
	failures := make(chan error, 1)
	sink, err := newSink(context.Background(), func(err error) { failures <- err }, "", "", nil,
		[]domain.CapturedEventSink{publishers[0], publishers[1], publishers[2]}, true, types.DecryptOptions{},
		func(_ context.Context, _ io.ReadCloser, emit func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
			return emit(packet)
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	select {
	case failure := <-failures:
		if !errors.Is(failure, firstError) || !errors.Is(failure, lastError) {
			t.Fatalf("fan-out lost one of its output errors: %v", failure)
		}
	case <-time.After(time.Second):
		t.Fatal("fan-out errors did not terminate the pipeline")
	}
	for i, publisher := range publishers {
		select {
		case event := <-publisher.events:
			formatted, formatErr := formatMessage(packet)
			if formatErr != nil {
				t.Fatal(formatErr)
			}
			if !bytes.Equal(event.Payload, formatted) || event.Sequence != 1 || event.UUID != packet.ConnectionID() {
				t.Fatalf("publisher %d received a different event", i)
			}
		default:
			t.Fatalf("publisher %d was skipped after another output failed", i)
		}
	}
	if err := sink.Close(); !errors.Is(err, firstError) || !errors.Is(err, lastError) {
		t.Fatalf("close lost an aggregated output error: %v", err)
	}
}

func TestSinkPlaintextFailureStillPublishesTypedEvent(t *testing.T) {
	packet := formatTestPacket("http/1.1", "response", []byte("synthetic response"))
	publisher := &typedOnlyPublisher{events: make(chan domain.CapturedEventEnvelope, 1)}
	release := make(chan struct{})
	failures := make(chan error, 1)
	sink, err := newSink(context.Background(), func(err error) { failures <- err }, filepath.Join(t.TempDir(), "plaintext"), "", nil,
		[]domain.CapturedEventSink{publisher}, false, types.DecryptOptions{},
		func(ctx context.Context, _ io.ReadCloser, emit func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
			select {
			case <-release:
				return emit(packet)
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	// Closing the real destination deterministically fails its next write.
	if err := sink.plainSink.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case failure := <-failures:
		var terminal *captureerrors.PipelineError
		if !errors.As(failure, &terminal) || !strings.Contains(terminal.Cause.Error(), "is closed") {
			t.Fatal("fan-out did not preserve the plaintext write failure")
		}
	case <-time.After(time.Second):
		t.Fatal("plaintext failure did not terminate the pipeline")
	}
	select {
	case event := <-publisher.events:
		formatted, formatErr := formatMessage(packet)
		if formatErr != nil {
			t.Fatal(formatErr)
		}
		if !bytes.Equal(event.Payload, formatted) || event.Sequence != 1 {
			t.Fatal("plaintext failure changed the typed event")
		}
	default:
		t.Fatal("plaintext failure prevented delivery to the typed publisher")
	}
	if err := sink.Close(); err == nil {
		t.Fatal("close swallowed the plaintext failure")
	}
}

func TestSinkTypedOnlyFailureInterruptsBlockedPublisher(t *testing.T) {
	publisher := &typedOnlyPublisher{entered: make(chan struct{}), aborted: make(chan struct{}), err: io.ErrClosedPipe}
	sink, err := newSink(context.Background(), nil, "", "", nil, []domain.CapturedEventSink{publisher}, true, types.DecryptOptions{},
		func(_ context.Context, _ io.ReadCloser, emit func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
			return emit(formatTestPacket("http/1.1", "response", []byte("synthetic response")))
		})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-publisher.entered:
	case <-time.After(time.Second):
		t.Fatal("publisher did not receive a reconstructed event")
	}
	sink.Fail(context.DeadlineExceeded)
	closed := make(chan error, 1)
	go func() { closed <- sink.Close() }()
	select {
	case err = <-closed:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("close lost the terminal deadline: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("typed-only failure left decryption blocked in its publisher")
	}
	if publisher.closed.Load() {
		t.Fatal("interrupting a borrowed publisher closed it")
	}
}

func TestSinkInvalidPcapngUnblocksWriteAndClose(t *testing.T) {
	for _, raw := range []bool{false, true} {
		name := "parsed"
		if raw {
			name = "raw"
		}
		t.Run(name, func(t *testing.T) {
			sink, err := NewSink(filepath.Join(t.TempDir(), "events.log"), "", nil, nil, types.DecryptOptions{RawChunks: raw})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				// Unblock a pending write even when the regression under test occurs.
				_ = sink.pipeWriter.Close()
				_ = sink.Close()
			})
			writeDone := make(chan error, 1)
			go func() {
				// More than the initial header ensures rejection leaves a pending write.
				_, err := sink.Write(bytes.Repeat([]byte{0xff}, 64))
				writeDone <- err
			}()
			select {
			case err := <-writeDone:
				if err == nil {
					t.Fatal("invalid pcapng write succeeded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("invalid pcapng left Write blocked")
			}
			closeDone := make(chan error, 1)
			go func() { closeDone <- sink.Close() }()
			select {
			case err := <-closeDone:
				if err == nil {
					t.Fatal("Close lost the pcapng parse error")
				}
				if again := sink.Close(); !errors.Is(again, err) {
					t.Fatalf("repeated Close changed error: %v, then %v", err, again)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("invalid pcapng left Close blocked")
			}
			if _, err := sink.Write([]byte("closed")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("Write after Close = %v, want io.ErrClosedPipe", err)
			}
		})
	}
}

func formatTestPacket(protocol, direction string, data []byte) *types.DecryptedPacket {
	transport := "tcp"
	if protocol == "quic" {
		transport = "udp"
	}
	return types.NewDecryptedPacket(transport, protocol, direction, data,
		time.Date(2026, time.November, 4, 12, 0, 0, 123456789, time.UTC), types.ConnectionKey{
			SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2"), SrcPort: 43210, DstPort: 443,
			Proto: transport, Pid: 17, FD: 4, ProcessName: "client", Generation: 2,
		})
}

func TestSinkBackgroundTermination(t *testing.T) {
	root := &os.PathError{Op: "read", Path: "SENSITIVE", Err: io.ErrUnexpectedEOF}
	for _, result := range []error{root, nil, io.EOF, decryptor.ErrConnectionFailures, context.Canceled, errors.Join(context.Canceled, root), errors.Join(root, sdkcrypto.ErrKeyLogResourceLimit)} {
		t.Run(fmt.Sprintf("%T", result), func(t *testing.T) {
			release := make(chan struct{})
			failures := make(chan error, 10)
			s, err := newSink(context.Background(), func(err error) { failures <- err }, filepath.Join(t.TempDir(), "plain"), "", nil, nil, false, types.DecryptOptions{},
				func(context.Context, io.ReadCloser, func(*types.DecryptedPacket) error, types.DecryptOptions) error {
					<-release
					return result
				})
			if err != nil {
				t.Fatal(err)
			}
			close(release)
			var terminal error
			select {
			case terminal = <-failures:
			case <-time.After(time.Second):
				t.Fatal("idle failure was not reported")
			}
			if !captureerrors.IsPipelineError(terminal) {
				t.Fatal("missing terminal classification")
			}
			if result != nil && !errors.Is(terminal, result) {
				t.Fatal("lost cause")
			}
			if errors.Is(result, root) {
				var pathErr *os.PathError
				if !errors.As(terminal, &pathErr) {
					t.Fatal("lost errors.As")
				}
			}
			if errors.Is(result, sdkcrypto.ErrKeyLogResourceLimit) && !strings.Contains(terminal.Error(), "keylog import resource limit exceeded") {
				t.Fatal("history masked resource limit reason")
			}
			if strings.Contains(terminal.Error(), "SENSITIVE") {
				t.Fatal("sensitive cause rendered")
			}
			var wg sync.WaitGroup
			for range 64 {
				wg.Go(func() {
					for range 100 {
						_, _ = s.Write([]byte("secret"))
						_ = s.Flush()
					}
					_ = s.Close()
				})
			}
			wg.Wait()
			if len(failures) != 0 {
				t.Fatal("reported failure more than once")
			}
			if !errors.Is(s.Close(), terminal) {
				t.Fatal("close lost terminal error")
			}
		})
	}
}

func TestSinkCloseUnblocksConcurrentWrite(t *testing.T) {
	entered := make(chan struct{})
	s, err := newSink(context.Background(), nil, filepath.Join(t.TempDir(), "plain"), "", nil, nil, false, types.DecryptOptions{},
		func(ctx context.Context, input io.ReadCloser, _ func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
			close(entered)
			// Delay consumption until Close has a chance to interrupt the writer.
			<-ctx.Done()
			return ctx.Err()
		})
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	writing := make(chan struct{})
	go func() { _, _ = s.Write(make([]byte, 1<<16)); close(writing) }()
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case <-done:
	case <-time.After(2 * shutdownTimeout):
		t.Fatal("close deadlocked behind writer")
	}
	select {
	case <-writing:
	case <-time.After(time.Second):
		t.Fatal("write remained blocked")
	}
}

func TestSinkNormalEOFAndCancel(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		s, err := newSink(ctx, func(error) { t.Error("normal shutdown reported failure") }, filepath.Join(t.TempDir(), "plain"), "", nil, nil, false, types.DecryptOptions{},
			func(_ context.Context, input io.ReadCloser, _ func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
				_, err := io.Copy(io.Discard, input)
				return err
			})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Write([]byte("input")); err != nil {
			t.Fatal(err)
		}
		if cancelFirst {
			cancel()
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		s.Fail(context.DeadlineExceeded)
		if s.Err() != nil {
			t.Fatal("late deadline changed completed shutdown")
		}
	}
}

func TestSinkCloseWithoutReadingEOF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		sink, err := newSink(t.Context(), nil, "", "", nil, []domain.CapturedEventSink{&typedOnlyPublisher{}}, true, types.DecryptOptions{},
			func(context.Context, io.ReadCloser, func(*types.DecryptedPacket) error, types.DecryptOptions) error {
				<-release
				return decryptor.ErrConnectionFailures
			})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- sink.Close() }()
		synctest.Wait() // Close is waiting for the SDK, which never consumed its input.
		close(release)
		if err := <-done; !captureerrors.IsPipelineError(err) || !errors.Is(err, decryptor.ErrConnectionFailures) {
			t.Fatal("concurrent Close masked early SDK termination")
		}
	})
}

func TestSinkShutdownClassification(t *testing.T) {
	// The SDK joins a marked connection history with any input or callback error.
	history := fmt.Errorf("%w: %w", decryptor.ErrConnectionFailures, errors.Join(io.ErrClosedPipe, context.DeadlineExceeded))
	unknown := errors.New("private failure detail")
	for _, tc := range []struct {
		name   string
		result error
		fatal  bool
	}{
		{"EOF", io.EOF, false},
		{"connections", errors.Join(errors.Join(history)), false},
		{"input", errors.Join(history, decryptor.ErrPipelineFailure), true},
		{"callback", errors.Join(history, decryptor.ErrEmitFailed), true},
		{"canceled", errors.Join(history, decryptor.ErrStreamCanceled), true},
		{"limit", errors.Join(history, sdkcrypto.ErrKeyLogResourceLimit), true},
		{"unknown", errors.Join(history, unknown), true},
		{"unknownWithMarker", errors.Join(decryptor.ErrConnectionFailures, unknown), true},
		{"mixedEOF", errors.Join(io.EOF, unknown), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			var failed atomic.Int32
			first := &typedOnlyPublisher{events: make(chan domain.CapturedEventEnvelope, 2)}
			second := &typedOnlyPublisher{events: make(chan domain.CapturedEventEnvelope, 2)}
			sink, err := newSink(parent, func(error) { failed.Add(1) }, "", "", nil, []domain.CapturedEventSink{first, second}, true, types.DecryptOptions{},
				func(ctx context.Context, input io.ReadCloser, emit func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
					if _, err := io.Copy(io.Discard, input); err != nil {
						return err
					}
					// Finish a request/response pair only after the local pipe EOF.
					for _, direction := range []string{"request", "response"} {
						if err := ctx.Err(); err != nil {
							return err
						}
						if err := emit(formatTestPacket("http/1.1", direction, []byte(direction))); err != nil {
							return err
						}
					}
					return tc.result
				})
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			sink.log = logger.New(&logs, false)
			cancel()
			err = sink.Close()
			if tc.fatal {
				if !captureerrors.IsPipelineError(err) || !errors.Is(err, tc.result) || failed.Load() != 1 {
					t.Fatal("shutdown lost a terminal cause or reported it more than once")
				}
				if strings.Contains(err.Error(), unknown.Error()) || logs.Len() != 0 {
					t.Fatal("shutdown exposed a private cause")
				}
				return
			}
			if err != nil || sink.Err() != nil || failed.Load() != 0 {
				t.Fatalf("ordinary drain failed: %v", err)
			}
			if err := sink.Close(); err != nil {
				t.Fatal(err)
			}
			wantWarnings := 0
			if tc.name == "connections" {
				wantWarnings = 1
			}
			if got := strings.Count(logs.String(), "Some connections could not be fully decoded"); got != wantWarnings {
				t.Fatalf("unexpected connection warning count: %d", got)
			}
			for _, p := range []*typedOnlyPublisher{first, second} {
				if len(p.events) != 2 || p.closed.Load() {
					t.Fatal("shutdown lost events or closed a borrowed publisher")
				}
				for i, direction := range []string{"request", "response"} {
					if event := <-p.events; event.Sequence != uint64(i+1) || event.Direction != direction {
						t.Fatal("shutdown reordered the last pair")
					}
				}
			}
		})
	}
}

func TestDiagnosticLogBoundedAndPrivate(t *testing.T) {
	var logs bytes.Buffer
	observer := diagnosticLogger(logger.New(&logs, true))
	for range 10000 {
		observer(types.Diagnostic{Code: "authentication_failed", ConnectionID: "PRIVATE_CONNECTION"})
	}
	if bytes.Count(logs.Bytes(), []byte("decrypt diagnostic")) != 1 || strings.Contains(logs.String(), "PRIVATE_CONNECTION") {
		t.Fatal("diagnostics unbounded or sensitive")
	}
}

func TestDiagnosticDisabledDebugDoesNotSuppressWarning(t *testing.T) {
	var logs bytes.Buffer
	observer := diagnosticLogger(logger.New(&logs, false))
	observer(types.Diagnostic{Code: "waiting_secret"})
	observer(types.Diagnostic{Code: "unsupported_protocol"})
	if !strings.Contains(logs.String(), "unsupported_protocol") {
		t.Fatal("disabled debug diagnostic suppressed the protocol warning")
	}
}

// recordingTLSConn records real crypto/tls ciphertext, not decrypted fixtures.
type recordingTLSConn struct {
	net.Conn
	record func([]byte)
}

func (c recordingTLSConn) Write(p []byte) (int, error) {
	c.record(bytes.Clone(p))
	return c.Conn.Write(p)
}

func TestSinkRealSDKMixedConnections(t *testing.T) {
	for _, link := range []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeRaw} {
		t.Run(link.String(), func(t *testing.T) { testSinkRealSDKMixedConnections(t, link) })
	}
}

func testSinkRealSDKMixedConnections(t *testing.T, link layers.LinkType) {
	certServer := httptest.NewTLSServer(nil)
	certs := certServer.TLS.Certificates
	certServer.Close()
	var capture bytes.Buffer
	encoder, err := pcapgo.NewNgWriter(&capture, link)
	if err != nil {
		t.Fatal(err)
	}
	var captureMu sync.Mutex
	timestamp := time.Unix(1700000000, 0)
	packet := func(port uint16, reverse, syn bool, seq uint32, payload []byte) {
		captureMu.Lock()
		defer captureMu.Unlock()
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(port), DstPort: 443, Seq: seq, SYN: syn, ACK: !syn || reverse, PSH: !syn, Window: 65535}
		if reverse {
			ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
			tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
		}
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Error(err)
			return
		}
		frame := []gopacket.SerializableLayer{ip, tcp, gopacket.Payload(payload)}
		if link == layers.LinkTypeEthernet {
			ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
			frame = append([]gopacket.SerializableLayer{ethernet}, frame...)
		}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, frame...); err != nil {
			t.Error(err)
			return
		}
		timestamp = timestamp.Add(time.Millisecond)
		data := buf.Bytes()
		if !syn && !reverse {
			// Client send context, as appended by Session.WritePacketWithProcess.
			data = append(data, 0xcc, 0x0c, 0x4c, 0xfc, 0, 0, 0, 42, 4, 't', 'o', 'o', 'l', 1, 1, 0, 0, 0, 0)
		}
		if err := encoder.WritePacket(gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Error(err)
		}
	}
	// An established flow without a captured handshake must not poison others.
	packet(44000, false, true, 0, nil)
	packet(44000, false, false, 1, []byte{23, 3, 3, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	for i := range 3 {
		port := uint16(44001 + i)
		packet(port, false, true, 0, nil)
		packet(port, true, true, 0, nil)
		clientConn, serverConn := net.Pipe()
		deadline := time.Now().Add(5 * time.Second)
		_ = clientConn.SetDeadline(deadline)
		_ = serverConn.SetDeadline(deadline)
		clientSeq, serverSeq := uint32(1), uint32(1)
		clientWire := recordingTLSConn{Conn: clientConn, record: func(p []byte) { packet(port, false, false, clientSeq, p); clientSeq += uint32(len(p)) }}
		serverWire := recordingTLSConn{Conn: serverConn, record: func(p []byte) { packet(port, true, false, serverSeq, p); serverSeq += uint32(len(p)) }}
		var secrets bytes.Buffer
		client := tls.Client(clientWire, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, KeyLogWriter: &secrets})
		server := tls.Server(serverWire, &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
		serverDone := make(chan error, 1)
		go func() {
			if err := server.Handshake(); err != nil {
				serverDone <- err
				return
			}
			buf := make([]byte, 7)
			if _, err := io.ReadFull(server, buf); err != nil {
				serverDone <- err
				return
			}
			_, err := server.Write([]byte("healthy-response"))
			serverDone <- err
		}()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, make([]byte, len("healthy-response"))); err != nil {
			t.Fatal(err)
		}
		if err := <-serverDone; err != nil {
			t.Fatal(err)
		}
		_ = clientConn.Close()
		_ = serverConn.Close()
		// First real connection has no keys; the next two have late DSBs.
		if i > 0 {
			if err := encoder.WriteDecryptionSecretsBlock(pcapgo.DSB_SECRETS_TYPE_TLS, secrets.Bytes()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := encoder.Flush(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plain")
	var logs bytes.Buffer
	s, err := NewSink(path, "", nil, nil, types.DecryptOptions{RawChunks: true, OnDiagnostic: diagnosticLogger(logger.New(&logs, true))})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Write(capture.Bytes()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(data, []byte(hex.EncodeToString([]byte("healthy-response")))) >= 2 {
			if bytes.Count(data, []byte(` pid=42 pname="tool" `)) < 2 || bytes.Contains(data, []byte(" pid=0 ")) {
				t.Fatal("live decryption lost client process attribution")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("healthy connections did not decrypt while stream remained open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-s.done:
		t.Fatal("connection failure terminated active stream")
	default:
	}
	if s.Err() != nil {
		t.Fatal("connection failure became terminal")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("connection failures aborted an otherwise drained SDK stream: %v", err)
	}
	if !s.connectionFailures {
		t.Fatal("expected the SDK to report the failed connections at EOF")
	}
	if bytes.Contains(logs.Bytes(), []byte("healthy-response")) {
		t.Fatal("plaintext leaked into diagnostics")
	}
}

func TestSinkRealSDKKeylogResourceLimit(t *testing.T) {
	var input bytes.Buffer
	encoder, err := pcapgo.NewNgWriter(&input, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	// An overlong synthetic comment exercises the real import limit without
	// allocating a large key cache or retaining real secrets.
	if err := encoder.WriteDecryptionSecretsBlock(pcapgo.DSB_SECRETS_TYPE_TLS, append([]byte("#"), bytes.Repeat([]byte{'x'}, 8192)...)); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Flush(); err != nil {
		t.Fatal(err)
	}
	failures := make(chan error, 1)
	sink, err := newSink(context.Background(), func(err error) { failures <- err }, filepath.Join(t.TempDir(), "plain"), "", nil, nil, false, types.DecryptOptions{}, decryptor.DecryptPcapngStreamWithOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	_, _ = sink.Write(input.Bytes())
	select {
	case terminal := <-failures:
		if !errors.Is(terminal, sdkcrypto.ErrKeyLogResourceLimit) {
			t.Fatalf("lost SDK resource cause: %v", terminal)
		}
		if !strings.Contains(terminal.Error(), "keylog import resource limit exceeded") || len(terminal.Error()) > 200 {
			t.Fatal("missing bounded resource diagnostic")
		}
	case <-time.After(time.Second):
		t.Fatal("resource failure was not propagated")
	}
}

func TestSinkFailureDuringConcurrentDeliveryAndClose(t *testing.T) {
	root := errors.New("SDK failure during shutdown")
	var failures atomic.Int64
	s, err := newSink(context.Background(), func(error) { failures.Add(1) }, filepath.Join(t.TempDir(), "plain"), "", nil, nil, false, types.DecryptOptions{},
		func(_ context.Context, input io.ReadCloser, _ func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
			_, _ = io.Copy(io.Discard, input)
			return root
		})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 64 {
		wg.Go(func() {
			<-start
			for range 100 {
				_, _ = s.Write([]byte("synthetic input"))
				_ = s.Flush()
			}
		})
	}
	for range 8 {
		wg.Go(func() {
			<-start
			if err := s.Close(); !errors.Is(err, root) {
				t.Error("shutdown lost SDK root cause")
			}
		})
	}
	close(start)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent delivery/close deadlocked")
	}
	if failures.Load() != 1 {
		t.Fatal("terminal failure not reported exactly once")
	}
}

// The decrypted-text path feeds the SDK through the same bounded packet queue
// as a native capture. An SDK that stops reading its input (its plaintext
// output is slow) must make the session drop packets at the 256 MiB bound,
// keep the pipeline alive, and fail the handler's Close with the drop count.
func TestSinkSlowConsumerBoundsPacketQueue(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates the 256 MiB production queue")
	}
	retained := func() int64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	base := retained()
	release := make(chan struct{})
	var stall atomic.Bool
	var consumed atomic.Int64
	var failures atomic.Int64
	var logs bytes.Buffer
	sink, err := newSink(context.Background(), func(error) { failures.Add(1) }, filepath.Join(t.TempDir(), "plain"), "", nil, nil, false, types.DecryptOptions{},
		func(_ context.Context, input io.ReadCloser, _ func(*types.DecryptedPacket) error, _ types.DecryptOptions) error {
			// Read the pcapng header, then stop reading until released.
			buf := make([]byte, 32<<10)
			for {
				if stall.Load() {
					<-release
				}
				n, err := input.Read(buf)
				consumed.Add(int64(n))
				if err != nil {
					return err
				}
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := handlers.NewLowLatencyPcapngHandler(sink, "lo", "", logger.New(&logs, false))
	if err != nil {
		t.Fatal(err)
	}
	session := handler.Session()
	stall.Store(true)

	// Session charge: frame bytes plus 128 bytes of per-packet overhead.
	const frame, limit = 1514, 256 << 20
	const capacity = limit / (frame + 128)
	const offered = 2 * capacity
	packet := make([]byte, frame)
	for i := range offered {
		if err := session.WritePacket(packet, time.Unix(1700000000, int64(i))); err != nil {
			t.Fatalf("WritePacket on a full queue = %v, want a counted drop", err)
		}
	}
	// The encoder buffers a few packets before the pipe blocks and the
	// consumer takes one more read; their charge is released, so slightly
	// more than capacity can be accepted.
	dropped := int(session.DroppedPackets())
	if dropped > offered-capacity || dropped < offered-capacity-32 {
		t.Fatalf("DroppedPackets() = %d, want about %d", dropped, offered-capacity)
	}
	stalled := retained() - base
	if stalled > limit+limit/8 {
		t.Fatalf("stalled SDK input retains %d heap bytes for a %d-byte bound", stalled, limit)
	}
	if sink.Err() != nil || failures.Load() != 0 {
		t.Fatalf("dropped packets terminated the pipeline: %v", sink.Err())
	}

	close(release)
	closeErr := handler.Close()
	if !errors.Is(closeErr, pcapng.ErrIncompleteCapture) || !strings.Contains(closeErr.Error(), fmt.Sprintf("dropped %d packets", dropped)) {
		t.Fatalf("handler Close = %v, want ErrIncompleteCapture reporting %d dropped packets", closeErr, dropped)
	}
	if again := handler.Close(); again == nil || again.Error() != closeErr.Error() {
		t.Fatalf("repeated Close = %v, want %v", again, closeErr)
	}
	if failures.Load() != 0 || consumed.Load() < int64(offered-dropped)*frame {
		t.Fatalf("SDK input received %d bytes for %d accepted packets (failures %d)", consumed.Load(), offered-dropped, failures.Load())
	}
	if bytes.Contains(logs.Bytes(), []byte("ERR")) {
		t.Fatalf("dropped packets were logged as errors: %s", logs.String())
	}
	t.Logf("offered %d packets, dropped %d, retained %d MiB heap while stalled, %d queue-full warnings; handler Close: %v",
		offered, dropped, stalled>>20, bytes.Count(logs.Bytes(), []byte("pcapng packet queue full")), closeErr)
}
