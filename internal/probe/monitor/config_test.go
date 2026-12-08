// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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

package monitor

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

func TestNewConfigDefaults(t *testing.T) {
	cfg := NewConfig()
	if cfg == nil {
		t.Fatal("NewConfig() returned nil")
	}
	if cfg.BaseConfig == nil {
		t.Fatal("NewConfig() embedded BaseConfig is nil")
	}
	if cfg.CaptureMode != handlers.ModeKeylog {
		t.Errorf("CaptureMode = %q, want %q", cfg.CaptureMode, handlers.ModeKeylog)
	}
	if !cfg.ScanInitial {
		t.Errorf("ScanInitial = false, want true")
	}
	if cfg.RescanIntervalSec != 0 {
		t.Errorf("RescanIntervalSec default = %d, want 0", cfg.RescanIntervalSec)
	}
	if cfg.EnginePerCpuMapSizeKB != 256 {
		t.Errorf("EnginePerCpuMapSizeKB default = %d, want 256", cfg.EnginePerCpuMapSizeKB)
	}
	if got := cfg.enginePerCpuMapSize(); got != 256*1024 {
		t.Errorf("enginePerCpuMapSize() = %d, want %d", got, 256*1024)
	}
}

func TestConfigValidateRejectsTextMode(t *testing.T) {
	cfg := NewConfig()
	cfg.CaptureMode = handlers.ModeText
	if err := cfg.Validate(); err == nil {
		t.Fatalf("Validate() with mode %q = nil, want error", handlers.ModeText)
	}
}

func TestConfigValidateAcceptsKeylogAndNormalizesAddress(t *testing.T) {
	const keylogPath = "/tmp/ecapture-monitor-test.keylog"

	for _, mode := range []string{handlers.ModeKeylog, handlers.ModeKey, ""} {
		name := mode
		if name == "" {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.CaptureMode = mode
			cfg.KeylogFile = keylogPath

			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
			if cfg.CaptureMode != handlers.ModeKeylog {
				t.Errorf("CaptureMode = %q, want %q", cfg.CaptureMode, handlers.ModeKeylog)
			}
			if cfg.EventCollectorAddr != keylogPath {
				t.Errorf("EventCollectorAddr = %q, want normalized %q", cfg.EventCollectorAddr, keylogPath)
			}

			// Validate() must be idempotent.
			if err := cfg.Validate(); err != nil {
				t.Fatalf("second Validate() error = %v", err)
			}
			if cfg.EventCollectorAddr != keylogPath {
				t.Errorf("after second Validate() EventCollectorAddr = %q, want %q", cfg.EventCollectorAddr, keylogPath)
			}
		})
	}
}

// The keylog destination is the --keylogfile native artifact; network
// delivery goes through the shared --output targets, so a keylog file is
// mandatory and a stale EventCollectorAddr cannot replace it.
func TestConfigValidateRequiresKeylogFile(t *testing.T) {
	cfg := NewConfig()
	cfg.EventCollectorAddr = "/tmp/ecapture-monitor-explicit.keylog"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() without KeylogFile = nil, want error")
	}
}

func TestConfigBytesValidJSON(t *testing.T) {
	cfg := NewConfig()
	cfg.KeylogFile = "/tmp/ecapture-monitor-test.keylog"

	b := cfg.Bytes()
	if len(b) == 0 {
		t.Fatal("Bytes() returned an empty slice")
	}
	if !json.Valid(b) {
		t.Fatalf("Bytes() = %q, not valid JSON", b)
	}

	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Bytes()) error = %v", err)
	}
	if decoded["capture_mode"] != handlers.ModeKeylog {
		t.Errorf("capture_mode = %v, want %q", decoded["capture_mode"], handlers.ModeKeylog)
	}
	if decoded["scan_initial"] != true {
		t.Errorf("scan_initial = %v, want true", decoded["scan_initial"])
	}
}

func TestConfigBytesRoundTripsNewFields(t *testing.T) {
	cfg := NewConfig()
	cfg.RescanIntervalSec = 30

	b := cfg.Bytes()
	if len(b) == 0 {
		t.Fatal("Bytes() returned an empty slice")
	}

	// Unmarshal into a freshly constructed Config so BaseConfig is non-nil.
	got := NewConfig()
	if err := json.Unmarshal(b, got); err != nil {
		t.Fatalf("json.Unmarshal(Bytes()) error = %v", err)
	}

	if got.RescanIntervalSec != cfg.RescanIntervalSec {
		t.Errorf("RescanIntervalSec round-trip = %d, want %d", got.RescanIntervalSec, cfg.RescanIntervalSec)
	}

	// The JSON keys are part of the wire contract; assert them explicitly.
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Bytes()) into map error = %v", err)
	}
	if _, ok := decoded["rescan_interval_sec"]; !ok {
		t.Error(`Bytes() JSON is missing the "rescan_interval_sec" key`)
	}
	if _, ok := decoded["engine_per_cpu_map_size_kb"]; !ok {
		t.Error(`Bytes() JSON is missing the "engine_per_cpu_map_size_kb" key`)
	}
}

func TestConfigValidateRejectsNonPositiveEngineMapSize(t *testing.T) {
	for _, kb := range []int{0, -1} {
		cfg := NewConfig()
		cfg.EnginePerCpuMapSizeKB = kb
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate() with EnginePerCpuMapSizeKB=%d: want error", kb)
		}
	}
}

func TestConfigValidateRescanInterval(t *testing.T) {
	for _, tt := range []struct {
		rescan  int
		wantErr bool
	}{{0, false}, {5, false}, {-1, true}} {
		cfg := NewConfig()
		cfg.KeylogFile = filepath.Join(t.TempDir(), "keys.log")
		cfg.RescanIntervalSec = tt.rescan
		err := cfg.Validate()
		if (err != nil) != tt.wantErr {
			t.Fatalf("rescan %d: Validate() error = %v, wantErr %v", tt.rescan, err, tt.wantErr)
		}
		if err == nil {
			if err := cfg.Validate(); err != nil {
				t.Fatalf("rescan %d: second Validate() error = %v", tt.rescan, err)
			}
		}
	}
}
