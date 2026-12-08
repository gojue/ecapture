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

package writers

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/websocket"
	"golang.org/x/sys/unix"
)

type recordingSink struct {
	mu         sync.Mutex
	data       bytes.Buffer
	flushErr   error
	closeErr   error
	flushCalls int
	closeCalls int
	closed     bool
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func (s *recordingSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, errors.New("closed")
	}
	return s.data.Write(p)
}

func (s *recordingSink) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushCalls++
	return s.flushErr
}

func (s *recordingSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeCalls++
	s.closed = true
	return s.closeErr
}

func (s *recordingSink) Name() string { return "recording" }

func (s *recordingSink) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.data.Bytes()...)
}

func TestCaptureArtifactsRequireFilesOrFIFOs(t *testing.T) {
	for _, address := range []string{"", "stdout", "stderr", "-", "tcp://127.0.0.1:9000", "ws://127.0.0.1:9000/", "/dev/null", t.TempDir()} {
		if err := ValidateArtifactFile(address); err == nil {
			t.Errorf("accepted invalid native destination %q", address)
		}
	}
	path := filepath.Join(t.TempDir(), "capture.pcapng")
	for _, address := range []string{path, "file://" + path} {
		if err := ValidateArtifactFile(address); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArtifactFile(path); err != nil {
		t.Fatal(err)
	}
}

func TestJSONSinkAppendsSensitiveRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.jsonl")
	var want string
	for _, record := range []string{"first\n", "second\n"} {
		sink, err := NewWriterFactory().CreateJSONSink(path)
		if err != nil {
			t.Fatal(err)
		}
		require.IsType(t, (*FileWriter)(nil), sink)
		require.NotNil(t, sink.(*FileWriter).synced, "regular JSON files must sync in the background")
		if _, err := sink.Write([]byte(record)); err != nil {
			t.Fatal(err)
		}
		want += record
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, want, string(data), "appended records must be visible before close")
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("JSON file permissions = %o", info.Mode().Perm())
	}
	if _, err := NewWriterFactory().CreateJSONSink("stdout"); err == nil {
		t.Fatal("JSON sink accepted terminal output")
	}
}

type syncTestFile struct {
	recordingSink
	syncCalls atomic.Int32
	onSync    func(int32) error
}

func (f *syncTestFile) Sync() error {
	call := f.syncCalls.Add(1)
	if f.onSync != nil {
		return f.onSync(call)
	}
	return nil
}

func publishJSONLine(t *testing.T, sink ByteSink) {
	t.Helper()
	_, err := sink.Write([]byte("{}\n"))
	require.NoError(t, err)
	require.NoError(t, sink.Flush())
}

func TestJSONFileSyncRecordLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := &syncTestFile{}
		sink := newSyncedFileSink(file)
		t.Cleanup(func() { require.NoError(t, sink.Close()) })
		for range 99 {
			publishJSONLine(t, sink)
		}
		synctest.Wait()
		require.Equal(t, int32(0), file.syncCalls.Load())
		publishJSONLine(t, sink)
		synctest.Wait()
		require.Equal(t, int32(1), file.syncCalls.Load())
	})
}

func TestJSONFileSyncAgeAndConcurrentWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := &syncTestFile{onSync: func(call int32) error {
			if call == 1 {
				time.Sleep(time.Second)
			}
			return nil
		}}
		sink := newSyncedFileSink(file)
		t.Cleanup(func() { _ = sink.Close() })
		time.Sleep(100 * time.Millisecond) // Measure the deadline from the first write.
		publishJSONLine(t, sink)
		time.Sleep(499 * time.Millisecond)
		publishJSONLine(t, sink)
		synctest.Wait()
		require.Equal(t, int32(0), file.syncCalls.Load())
		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.Equal(t, int32(1), file.syncCalls.Load(), "oldest record reached 500 ms")

		start := time.Now()
		publishJSONLine(t, sink)
		require.Zero(t, time.Since(start), "write waited for the in-flight sync")
		require.NoError(t, sink.Close())
		require.Equal(t, time.Second, time.Since(start), "close must wait for the in-flight sync")
		require.Equal(t, int32(2), file.syncCalls.Load(), "close must sync the last record")
	})
}

func TestJSONFileReportsBackgroundSyncError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		syncErr := errors.New("sync failed")
		retryErr := errors.New("final sync failed")
		file := &syncTestFile{onSync: func(call int32) error {
			if call == 1 {
				return syncErr
			}
			return retryErr
		}}
		sink := newSyncedFileSink(file)
		t.Cleanup(func() { _ = sink.Close() })
		publishJSONLine(t, sink)
		time.Sleep(fileSyncInterval)
		synctest.Wait()
		require.ErrorIs(t, sink.Flush(), syncErr)
		n, err := sink.Write([]byte("later\n"))
		require.Zero(t, n)
		require.ErrorIs(t, err, syncErr)
		err = sink.Close()
		require.ErrorIs(t, err, syncErr)
		require.ErrorIs(t, err, retryErr)
	})
}

// newSyncTestFileWriter builds the FileWriter that NewFileWriter returns for a
// regular file, around a file whose syncs are counted.
func newSyncTestFileWriter(file *syncTestFile, bufferSize int) *FileWriter {
	w := &FileWriter{path: "sync-test", synced: newSyncedFileSink(file)}
	if bufferSize > 0 {
		w.buffered = bufio.NewWriterSize(w.synced, bufferSize)
	}
	return w
}

// Native keylog (unbuffered) and pcapng (buffered) files follow the JSON file
// policy: Flush does not fsync, syncs happen after fileSyncRecords writes or
// fileSyncInterval, and Close syncs the remainder.
func TestFileWriterFlushBatchesSyncs(t *testing.T) {
	for _, bufferSize := range []int{0, 64 * 1024} {
		t.Run(fmt.Sprintf("buffer=%d", bufferSize), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				file := &syncTestFile{}
				w := newSyncTestFileWriter(file, bufferSize)
				record := []byte("CLIENT_RANDOM 00 11\n")
				writeAndFlush := func() {
					t.Helper()
					_, err := w.Write(record)
					require.NoError(t, err)
					require.NoError(t, w.Flush())
				}
				for range fileSyncRecords - 1 {
					writeAndFlush()
				}
				synctest.Wait()
				require.Equal(t, int32(0), file.syncCalls.Load(), "Flush must not fsync")
				require.Equal(t, (fileSyncRecords-1)*len(record), len(file.Bytes()), "flushed records must reach the file")
				writeAndFlush()
				synctest.Wait()
				require.Equal(t, int32(1), file.syncCalls.Load(), "record limit reached")

				writeAndFlush()
				time.Sleep(fileSyncInterval)
				synctest.Wait()
				require.Equal(t, int32(2), file.syncCalls.Load(), "oldest unsynced record reached the interval")

				writeAndFlush()
				require.NoError(t, w.Close())
				require.Equal(t, int32(3), file.syncCalls.Load(), "Close must sync the last record")
				require.True(t, file.closed)
				require.Equal(t, bytes.Repeat(record, fileSyncRecords+2), file.Bytes())
			})
		})
	}
}

func TestFileWriterReportsBackgroundSyncError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		syncErr := errors.New("sync failed")
		file := &syncTestFile{onSync: func(int32) error { return syncErr }}
		w := newSyncTestFileWriter(file, 0)
		_, err := w.Write([]byte("CLIENT_RANDOM 00 11\n"))
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		time.Sleep(fileSyncInterval)
		synctest.Wait()
		require.ErrorIs(t, w.Flush(), syncErr)
		_, err = w.Write([]byte("later\n"))
		require.ErrorIs(t, err, syncErr)
		require.ErrorIs(t, w.Close(), syncErr)
		require.True(t, file.closed)
	})
}

// Flush must leave every record readable from the file before Close, which is
// what live keylog consumers rely on.
func TestFileWriterFlushMakesRegularFileDataVisible(t *testing.T) {
	for _, format := range []EventFormat{EventFormatKeylog, EventFormatPcapng} {
		t.Run(string(format), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "capture."+string(format))
			sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{Address: path, Format: format})
			require.NoError(t, err)
			require.NotNil(t, sink.(*FileWriter).synced)
			var want []byte
			for _, record := range []string{"first\n", "second\n"} {
				_, err := sink.Write([]byte(record))
				require.NoError(t, err)
				require.NoError(t, sink.Flush())
				want = append(want, record...)
				data, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, string(want), string(data))
			}
			require.NoError(t, sink.Close())
			require.NoError(t, sink.Close())
		})
	}
}

func TestNativeFileURIPreservesLiteralEscapes(t *testing.T) {
	dir := t.TempDir()
	protected := filepath.Join(dir, "capture.pcapng")
	if err := os.WriteFile(protected, []byte("existing JSON output\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "capture%2Epcapng")
	address := (&url.URL{Scheme: "file", Path: path}).String()
	if err := ValidateArtifactFile(address); err != nil {
		t.Fatal(err)
	}
	sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{Address: address, Format: EventFormatPcapng})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	if _, err := sink.Write([]byte("native bytes")); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "native bytes" {
		t.Fatalf("literal percent filename = %q, %v", data, err)
	}
	data, err = os.ReadFile(protected)
	if err != nil || string(data) != "existing JSON output\n" {
		t.Fatalf("file URI overwrote another destination: %q, %v", data, err)
	}
}

func TestNativeKeylogAppendPreservesEarlierGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.keys")
	if err := os.WriteFile(path, []byte("old process data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for generation, record := range []string{"CLIENT_RANDOM first first\n", "CLIENT_RANDOM second second\n"} {
		sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{
			Address: path, Format: EventFormatKeylog, Append: generation != 0,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sink.Write([]byte(record)); err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "CLIENT_RANDOM first first\nCLIENT_RANDOM second second\n" {
		t.Fatal("reload truncated existing keylog records or retained stale process data")
	}
}

func TestKeylogWriterOwnsGenericSink(t *testing.T) {
	flushErr := errors.New("flush failed")
	closeErr := errors.New("close failed")
	sink := &recordingSink{flushErr: flushErr, closeErr: closeErr}
	writer := NewKeylogWriter(sink)
	input := []byte("CLIENT_RANDOM aa bb\r\n")
	original := append([]byte(nil), input...)
	if n, err := writer.Write(input); err != nil || n != len(input) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(input))
	}
	if !bytes.Equal(input, original) {
		t.Fatal("Write mutated caller data")
	}
	if got := string(sink.Bytes()); got != "CLIENT_RANDOM aa bb\n" {
		t.Fatalf("encoded keylog = %q", got)
	}
	first := writer.Close()
	second := writer.Close()
	if !errors.Is(first, flushErr) || !errors.Is(first, closeErr) {
		t.Fatalf("Close() did not aggregate errors: %v", first)
	}
	if first.Error() != second.Error() {
		t.Fatalf("repeated Close() changed error: first=%v second=%v", first, second)
	}
	if sink.closeCalls != 1 {
		t.Fatalf("sink Close() calls = %d, want 1", sink.closeCalls)
	}
}

func TestIOWriterAdapterReportsShortWriteAndConcurrentClose(t *testing.T) {
	adapter := NewIOWriterAdapter(shortWriter{}, "short")
	if _, err := adapter.Write([]byte("abc")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write() error = %v, want io.ErrShortWrite", err)
	}

	sink := &recordingSink{}
	closable := NewIOWriterAdapter(sink, "recording")
	const goroutines = 32
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = closable.Close()
		}()
	}
	wg.Wait()
	if sink.closeCalls != 1 {
		t.Fatalf("underlying Close calls = %d, want 1", sink.closeCalls)
	}
	if _, err := closable.Write([]byte("closed")); err == nil {
		t.Fatal("write after concurrent Close should fail")
	}
}

func TestWriterFactoryValidationMatrix(t *testing.T) {
	factory := NewWriterFactory()
	tests := []struct {
		name    string
		options EventSinkOptions
		wantErr bool
	}{
		{name: "text default stdout", options: EventSinkOptions{Format: EventFormatText}},
		{name: "explicit keylog stdout", options: EventSinkOptions{Format: EventFormatKeylog, Address: "stdout"}},
		{name: "pcap TCP", options: EventSinkOptions{Format: EventFormatPcapng, Address: "tcp://127.0.0.1:9000"}},
		{name: "binary websocket", options: EventSinkOptions{Format: EventFormatPcapng, Address: "ws://127.0.0.1:9000/stream"}},
		{name: "file URI", options: EventSinkOptions{Format: EventFormatKeylog, Address: "file:///tmp/a.keys"}},
		{name: "keylog needs destination", options: EventSinkOptions{Format: EventFormatKeylog}, wantErr: true},
		{name: "pcap needs destination", options: EventSinkOptions{Format: EventFormatPcapng}, wantErr: true},
		{name: "unsupported scheme", options: EventSinkOptions{Format: EventFormatText, Address: "udp://127.0.0.1:9"}, wantErr: true},
		{name: "malformed TCP", options: EventSinkOptions{Format: EventFormatText, Address: "tcp://missing-port"}, wantErr: true},
		{name: "pcap rotation", options: EventSinkOptions{Format: EventFormatPcapng, Address: "/tmp/a.pcapng", RotateConfig: &RotateConfig{EnableRotate: true}}, wantErr: true},
		{name: "network rotation", options: EventSinkOptions{Format: EventFormatText, Address: "tcp://127.0.0.1:9000", RotateConfig: &RotateConfig{EnableRotate: true}}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := factory.ValidateEventSinkAddress(test.options)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateEventSinkAddress() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
	if err := ValidateChannelSeparation(EventFormatPcapng, "stdout", "stdout"); err == nil {
		t.Fatal("pcapng and operational logs must not share stdout")
	}
}

func TestNormalizeEventAddressIsIdempotent(t *testing.T) {
	address, err := NormalizeEventAddress(EventFormatKeylog, "", "/tmp/a.keys", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := NormalizeEventAddress(EventFormatKeylog, address, "/tmp/a.keys", "")
	if err != nil || second != address {
		t.Fatalf("second normalization = (%q, %v), want (%q, nil)", second, err, address)
	}
	if _, err := NormalizeEventAddress(EventFormatKeylog, "tcp://127.0.0.1:1", "/tmp/a.keys", ""); err == nil {
		t.Fatal("explicit and legacy primary destinations must conflict")
	}
}

func TestTextAndOperationalSinkDestinations(t *testing.T) {
	const payload = "output-pipeline-record\n"
	tests := []struct {
		name string
		new  func(*testing.T, bool) (ByteSink, <-chan []byte, func())
	}{
		{
			name: "file",
			new: func(t *testing.T, operational bool) (ByteSink, <-chan []byte, func()) {
				path := filepath.Join(t.TempDir(), "output.log")
				var (
					sink ByteSink
					err  error
				)
				if operational {
					sink, err = NewWriterFactory().CreateOperationalSink(path, nil)
				} else {
					sink, err = NewWriterFactory().CreateEventSink(EventSinkOptions{Format: EventFormatText, Address: path})
				}
				if err != nil {
					t.Fatal(err)
				}
				result := make(chan []byte, 1)
				return sink, result, func() {
					data, readErr := os.ReadFile(path)
					if readErr != nil {
						t.Error(readErr)
					}
					result <- data
				}
			},
		},
		{
			name: "TCP",
			new: func(t *testing.T, operational bool) (ByteSink, <-chan []byte, func()) {
				address, result, stop := startTCPReceiver(t)
				var (
					sink ByteSink
					err  error
				)
				if operational {
					sink, err = NewWriterFactory().CreateOperationalSink("tcp://"+address, nil)
				} else {
					sink, err = NewWriterFactory().CreateEventSink(EventSinkOptions{Format: EventFormatText, Address: "tcp://" + address})
				}
				if err != nil {
					t.Fatal(err)
				}
				return sink, result, stop
			},
		},
		{
			name: "WebSocket",
			new: func(t *testing.T, operational bool) (ByteSink, <-chan []byte, func()) {
				url, result, stop := startWebSocketReceiver(t)
				var (
					sink ByteSink
					err  error
				)
				if operational {
					sink, err = NewWriterFactory().CreateOperationalSink(url, nil)
				} else {
					sink, err = NewWriterFactory().CreateEventSink(EventSinkOptions{Format: EventFormatText, Address: url})
				}
				if err != nil {
					t.Fatal(err)
				}
				return sink, result, stop
			},
		},
	}
	for _, operational := range []bool{false, true} {
		channel := "event"
		if operational {
			channel = "operational"
		}
		for _, test := range tests {
			t.Run(channel+"/"+test.name, func(t *testing.T) {
				sink, result, stop := test.new(t, operational)
				if _, err := sink.Write([]byte(payload)); err != nil {
					t.Fatal(err)
				}
				if err := sink.Flush(); err != nil {
					t.Fatal(err)
				}
				if err := sink.Close(); err != nil {
					t.Fatal(err)
				}
				stop()
				if got := string(<-result); got != payload {
					t.Fatalf("received data = %q, want %q", got, payload)
				}
			})
		}
	}
}

func TestTextAndOperationalFilePoliciesRemainDistinct(t *testing.T) {
	t.Run("text event appends", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "event.log")
		if err := os.WriteFile(path, []byte("existing\n"), 0644); err != nil {
			t.Fatal(err)
		}
		sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{
			Format:  EventFormatText,
			Address: path,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = sink.Write([]byte("event\n")); err != nil {
			t.Fatal(err)
		}
		if err = sink.Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := string(data), "existing\nevent\n"; got != want {
			t.Fatalf("event file = %q, want %q", got, want)
		}
	})

	t.Run("operational log truncates", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "operational.log")
		if err := os.WriteFile(path, []byte("existing\n"), 0644); err != nil {
			t.Fatal(err)
		}
		sink, err := NewWriterFactory().CreateOperationalSink(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = sink.Write([]byte("operational\n")); err != nil {
			t.Fatal(err)
		}
		if err = sink.Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := string(data), "operational\n"; got != want {
			t.Fatalf("operational file = %q, want %q", got, want)
		}
	})
}

func TestSensitiveTextFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reconstructed.log")
	sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{
		Address: path, Format: EventFormatText, Sensitive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("sensitive text permissions = %o, want 600", got)
	}
}

func TestKeylogWriterDestinations(t *testing.T) {
	const record = "CLIENT_RANDOM aa bb"
	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "keys.log")
		sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{Format: EventFormatKeylog, Address: path})
		if err != nil {
			t.Fatal(err)
		}
		writer := NewKeylogWriter(sink)
		if _, err = writer.Write([]byte(record)); err != nil {
			t.Fatal(err)
		}
		if err = writer.Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != record+"\n" {
			t.Fatalf("file data = %q", data)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Fatalf("keylog permissions = %o, want 600", got)
		}
	})

	t.Run("TCP", func(t *testing.T) {
		address, received, stop := startTCPReceiver(t)
		sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{Format: EventFormatKeylog, Address: "tcp://" + address})
		if err != nil {
			t.Fatal(err)
		}
		writer := NewKeylogWriter(sink)
		if _, err = writer.Write([]byte(record)); err != nil {
			t.Fatal(err)
		}
		if err = writer.Close(); err != nil {
			t.Fatal(err)
		}
		stop()
		if got := string(<-received); got != record+"\n" {
			t.Fatalf("TCP data = %q", got)
		}
	})

	t.Run("WebSocket", func(t *testing.T) {
		url, received, stop := startWebSocketReceiver(t)
		sink, err := NewWriterFactory().CreateEventSink(EventSinkOptions{Format: EventFormatKeylog, Address: url})
		if err != nil {
			t.Fatal(err)
		}
		writer := NewKeylogWriter(sink)
		if _, err = writer.Write([]byte(record)); err != nil {
			t.Fatal(err)
		}
		if err = writer.Close(); err != nil {
			t.Fatal(err)
		}
		stop()
		if got := string(<-received); got != record+"\n" {
			t.Fatalf("WebSocket data = %q", got)
		}
	})
}

func startTCPReceiver(t *testing.T) (string, <-chan []byte, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan []byte, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			result <- nil
			return
		}
		data, _ := io.ReadAll(conn)
		_ = conn.Close()
		result <- data
	}()
	var once sync.Once
	return listener.Addr().String(), result, func() { once.Do(func() { _ = listener.Close() }) }
}

func startWebSocketReceiver(t *testing.T) (string, <-chan []byte, func()) {
	t.Helper()
	result := make(chan []byte, 1)
	server := httptest.NewServer(websocket.Handler(func(conn *websocket.Conn) {
		var stream bytes.Buffer
		for {
			var frame []byte
			if err := websocket.Message.Receive(conn, &frame); err != nil {
				break
			}
			_, _ = stream.Write(frame)
		}
		result <- stream.Bytes()
	}))
	var once sync.Once
	return "ws" + server.URL[4:] + "/", result, func() { once.Do(server.Close) }
}

func TestTCPAbortUnblocksWriteAndFlush(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		t.Run(fmt.Sprint(buffered), func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = server.Close() }()
			sink := &TcpWriter{conn: client, addr: "test"}
			if buffered {
				sink.buffered = bufio.NewWriterSize(client, 64)
			}
			done := make(chan error, 1)
			go func() {
				_, err := sink.Write([]byte("sensitive"))
				if err == nil {
					err = sink.Flush()
				}
				done <- err
			}()
			sink.Abort()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("blocked output succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("Abort waited for writer mutex")
			}
			var wg sync.WaitGroup
			for range 10 {
				wg.Go(func() { _ = sink.Close() })
			}
			wg.Wait()
		})
	}
}

// Keep the reader nonblocking so fixture setup cannot hang before a writer opens.
func openTestFIFO(t *testing.T) (string, *os.File) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.fifo")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return path, reader
}

func TestFIFOSinksPreserveBytesAndClose(t *testing.T) {
	for _, format := range []string{"text", "keylog", "pcapng", "json"} {
		t.Run(format, func(t *testing.T) {
			path, reader := openTestFIFO(t)
			if err := ValidateArtifactFile(path); err != nil {
				t.Fatal(err)
			}
			factory := NewWriterFactory()
			var sink ByteSink
			var err error
			if format == "json" {
				sink, err = factory.CreateJSONSink("file://" + path)
			} else {
				sink, err = factory.CreateEventSink(EventSinkOptions{Address: path, Format: EventFormat(format)})
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sink.Close() })
			if fw, ok := sink.(*FileWriter); !ok || fw.synced != nil {
				t.Fatalf("FIFO sink = %T, want an unsynced *FileWriter", sink)
			}
			if err := reader.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			type result struct {
				data []byte
				err  error
			}
			received := make(chan result, 1)
			go func() { data, err := io.ReadAll(reader); received <- result{data, err} }()
			payload := bytes.Repeat([]byte("FIFO payload\n"), 10000)
			if n, err := sink.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("write = %d, %v", n, err)
			}
			if err := sink.Flush(); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := sink.Close(); err != nil {
					t.Fatal(err)
				}
			}
			got := <-received
			if got.err != nil || !bytes.Equal(got.data, payload) {
				t.Fatalf("FIFO bytes differ: received %d bytes, %v", len(got.data), got.err)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode()&os.ModeNamedPipe == 0 || info.Mode().Perm() != 0600 {
				t.Fatalf("FIFO type or permissions changed: %v", err)
			}
		})
	}
}

func TestFIFORequiresReaderAndRejectsRotation(t *testing.T) {
	path, reader := openTestFIFO(t)
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileWriter(FileWriterConfig{Path: path}); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("missing reader = %v, want ENXIO", err)
	}
	if _, err := NewFileWriter(FileWriterConfig{Path: path, EnableRotate: true, MaxSizeMB: 1}); err == nil {
		t.Fatal("FIFO rotation accepted")
	}
}

func TestFIFOWriteFailureIsBoundedAndSticky(t *testing.T) {
	for _, failure := range []string{"disconnect", "write-timeout", "flush-timeout"} {
		t.Run(failure, func(t *testing.T) {
			path, reader := openTestFIFO(t)
			config := FileWriterConfig{Path: path}
			if failure == "flush-timeout" {
				config.BufferSize = 1 << 20
			}
			writer, err := NewFileWriter(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = writer.Close() })
			writer.writeTimeout = 50 * time.Millisecond
			want := os.ErrDeadlineExceeded
			if failure == "disconnect" {
				if err := reader.Close(); err != nil {
					t.Fatal(err)
				}
				want = unix.EPIPE
			}
			_, err = writer.Write(make([]byte, 1<<20))
			if failure == "flush-timeout" {
				if err != nil {
					t.Fatal(err)
				}
				err = writer.Flush()
			}
			if !errors.Is(err, want) {
				t.Fatalf("write/flush = %v, want %v", err, want)
			}
			if n, err := writer.Write([]byte("later")); n != 0 || !errors.Is(err, want) {
				t.Fatalf("failed stream resumed: %d, %v", n, err)
			}
			if err := writer.Flush(); !errors.Is(err, want) {
				t.Fatalf("flush lost error: %v", err)
			}
			for range 2 {
				if err := writer.Close(); !errors.Is(err, want) {
					t.Fatalf("close lost error: %v", err)
				}
			}
		})
	}
}
