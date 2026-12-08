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

package base

import (
	"context"
	"testing"
	"time"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

// truncateTestConfig is a minimal configuration that also selects a capture
// mode, so tests can exercise the text-only --tsize gate.
type truncateTestConfig struct {
	*config.BaseConfig
	mode string
}

func (c *truncateTestConfig) GetCaptureMode() string { return c.mode }

// truncatableTestEvent records the last truncation limit applied by BaseProbe.
type truncatableTestEvent struct {
	truncatedTo uint64
}

func (e *truncatableTestEvent) DecodeFromBytes([]byte) error { return nil }
func (e *truncatableTestEvent) String() string               { return "" }
func (e *truncatableTestEvent) StringHex() string            { return "" }
func (e *truncatableTestEvent) Clone() domain.Event          { return &truncatableTestEvent{} }
func (e *truncatableTestEvent) Type() domain.EventType       { return domain.EventTypeOutput }
func (e *truncatableTestEvent) UUID() string                 { return "truncatable-test" }
func (e *truncatableTestEvent) Validate() error              { return nil }
func (e *truncatableTestEvent) TruncatePayload(max uint64)   { e.truncatedTo = max }

func TestBaseProbeTruncateSizeTextModeOnly(t *testing.T) {
	keylogCfg := &truncateTestConfig{BaseConfig: config.NewBaseConfig(), mode: "keylog"}
	keylogCfg.TruncateSize = 128
	keylogProbe := NewBaseProbe("test-keylog")
	if err := keylogProbe.Initialize(context.Background(), keylogCfg); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	defer func() { _ = keylogProbe.Close() }()
	if keylogProbe.truncateSize != 0 {
		t.Fatalf("truncateSize = %d, want 0 in keylog mode", keylogProbe.truncateSize)
	}

	textCfg := &truncateTestConfig{BaseConfig: config.NewBaseConfig(), mode: "text"}
	textCfg.TruncateSize = 64
	textProbe := NewBaseProbe("test-text")
	if err := textProbe.Initialize(context.Background(), textCfg); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	defer func() { _ = textProbe.Close() }()
	if textProbe.truncateSize != 64 {
		t.Fatalf("truncateSize = %d, want 64 in text mode", textProbe.truncateSize)
	}
}

func TestBaseProbeApplyPayloadTruncation(t *testing.T) {
	probe := NewBaseProbe("test-probe")

	// Disabled: nothing is touched.
	event := &truncatableTestEvent{}
	probe.applyPayloadTruncation(event)
	if event.truncatedTo != 0 {
		t.Fatalf("truncatedTo = %d, want 0 when --tsize is disabled", event.truncatedTo)
	}

	probe.truncateSize = 32
	probe.applyPayloadTruncation(event)
	if event.truncatedTo != 32 {
		t.Fatalf("truncatedTo = %d, want 32", event.truncatedTo)
	}

	// Events without payload data are ignored.
	probe.applyPayloadTruncation(&fakePlainEvent{})
}

func TestNewBaseProbe(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	if probe == nil {
		t.Fatal("NewBaseProbe returned nil")
		return
	}
	if probe.Name() != "test-probe" {
		t.Errorf("expected name 'test-probe', got '%s'", probe.Name())
	}
	if probe.IsRunning() {
		t.Error("newly created probe should not be running")
	}
}

type textSourceConfig struct {
	*config.BaseConfig
	mode, source string
}

func (c *textSourceConfig) GetCaptureMode() string { return c.mode }
func (c *textSourceConfig) GetTextSource() string  { return c.source }

func TestTextSourceOutputRouting(t *testing.T) {
	cfg := &textSourceConfig{BaseConfig: config.NewBaseConfig(), mode: handlers.ModeText, source: handlers.TextSourceHook}
	if !usesTextOutput(cfg) || usesPcapngTextSource(cfg) || captureFormat(cfg) != domain.CaptureFormatText {
		t.Fatal("hook text must use the normal text output")
	}
	cfg.source = handlers.TextSourcePcapng
	if usesTextOutput(cfg) || !usesPcapngTextSource(cfg) || captureFormat(cfg) != domain.CaptureFormatText {
		t.Fatal("pcapng text must use only the reconstructed text output")
	}
}

func TestBaseProbeInitialize(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	cfg := config.NewBaseConfig()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := probe.Initialize(ctx, cfg)
	if err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	if probe.Config() != cfg {
		t.Error("config not set correctly")
	}
	if probe.Dispatcher() == nil {
		t.Error("dispatcher not initialized")
	}
	cancel()
	<-probe.RuntimeDone()
	if probe.Context().Err() != context.Canceled || probe.RuntimeError() != nil {
		t.Error("parent cancellation must remain normal")
	}
}

func TestBaseProbeInitializeInvalidConfig(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	cfg := &config.BaseConfig{
		PerCpuMapSize: -1, // Invalid
	}
	ctx := context.Background()

	err := probe.Initialize(ctx, cfg)
	if err == nil {
		t.Error("Initialize() should return error for invalid config")
	}
}

func TestBaseProbeInitializeNilConfig(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	ctx := context.Background()

	err := probe.Initialize(ctx, nil)
	if err == nil {
		t.Error("Initialize() should return error for nil config")
	}
}

func TestBaseProbeLifecycle(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	cfg := config.NewBaseConfig()
	ctx := context.Background()

	// Initialize
	err := probe.Initialize(ctx, cfg)
	if err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	// Start
	err = probe.Start(ctx)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !probe.IsRunning() {
		t.Error("probe should be running after Start()")
	}

	// Start again (should error)
	err = probe.Start(ctx)
	if err == nil {
		t.Error("Start() should return error when already running")
	}

	// Stop
	err = probe.Stop(ctx)
	if err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if probe.IsRunning() {
		t.Error("probe should not be running after Stop()")
	}

	// Close
	err = probe.Close()
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if probe.IsRunning() {
		t.Error("probe should not be running after Close()")
	}
}

func TestBaseProbeCloseWithReaders(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	cfg := config.NewBaseConfig()
	ctx := context.Background()

	err := probe.Initialize(ctx, cfg)
	if err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	// Add a mock reader
	mockReader := &mockCloser{closed: false}
	probe.readers = append(probe.readers, mockReader)

	err = probe.Close()
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if !mockReader.closed {
		t.Error("reader was not closed")
	}
	if len(probe.readers) != 0 {
		t.Errorf("expected 0 readers after close, got %d", len(probe.readers))
	}
}

func TestBaseProbeStopAndClose(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	cfg := config.NewBaseConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	err := probe.Initialize(ctx, cfg)
	if err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	err = probe.Start(ctx)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	// Stop multiple times should not error
	_ = probe.Stop(ctx)
	err = probe.Stop(ctx)
	if err != nil {
		t.Errorf("Stop() should not error when called multiple times")
	}

	err = probe.Close()
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

// mockCloser implements the closer interface for testing
type mockCloser struct {
	closed bool
}

func (m *mockCloser) Close() error {
	m.closed = true
	return nil
}
