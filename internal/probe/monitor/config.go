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
	"fmt"
	"strings"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/output/writers"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

// DefaultEnginePerCpuMapSizeKB is the default per-CPU perf buffer size, in KB,
// for the exec watcher and each keylog engine. Master-secret events are about
// 472 bytes, so 256 KB per CPU holds hundreds of them without the multi-MB
// rings the payload-capturing probes need.
const DefaultEnginePerCpuMapSizeKB = 256

// Config configures the monitor probe. The monitor captures session keys
// only (keylog mode).
type Config struct {
	*config.BaseConfig

	CaptureMode string `json:"capture_mode"`
	KeylogFile  string `json:"keylog_file"`

	// ScanInitial attaches to processes already running when the monitor starts.
	ScanInitial bool `json:"scan_initial"`

	// RescanIntervalSec re-scans /proc every N seconds (0 disables). This
	// recovers processes the short exec retries missed (late dlopen(), lost
	// exec events) and, when > 0, enables purging attachments whose file no
	// live process has mapped for two consecutive rescans.
	RescanIntervalSec int `json:"rescan_interval_sec"`

	// EnginePerCpuMapSizeKB is the per-CPU perf buffer size in KB used by the
	// exec watcher and each keylog engine, independent of --mapsize.
	EnginePerCpuMapSizeKB int `json:"engine_per_cpu_map_size_kb"`
}

// enginePerCpuMapSize returns the engine/watcher per-CPU buffer size in bytes.
func (c *Config) enginePerCpuMapSize() int {
	kb := c.EnginePerCpuMapSizeKB
	if kb <= 0 {
		kb = DefaultEnginePerCpuMapSizeKB
	}
	return kb * 1024
}

// NewConfig returns a monitor config with sensible defaults.
func NewConfig() *Config {
	return &Config{
		BaseConfig:  config.NewBaseConfig(),
		CaptureMode: handlers.ModeKeylog,
		ScanInitial: true,

		EnginePerCpuMapSizeKB: DefaultEnginePerCpuMapSizeKB,
	}
}

// Validate validates the configuration. It is idempotent.
func (c *Config) Validate() error {
	if err := c.BaseConfig.Validate(); err != nil {
		return fmt.Errorf("base config validation failed: %w", err)
	}

	if c.RescanIntervalSec < 0 {
		return fmt.Errorf("invalid --rescan-interval %d: must be >= 0", c.RescanIntervalSec)
	}
	if c.EnginePerCpuMapSizeKB <= 0 {
		return fmt.Errorf("invalid --engine-mapsize %d: must be > 0", c.EnginePerCpuMapSizeKB)
	}

	mode := strings.ToLower(c.CaptureMode)
	switch mode {
	case "", handlers.ModeKeylog, handlers.ModeKey:
		c.CaptureMode = handlers.ModeKeylog
		if err := writers.ValidateCaptureArtifacts(handlers.ModeKeylog, c.KeylogFile, ""); err != nil {
			return err
		}
		c.EventCollectorAddr = c.KeylogFile
		return nil
	default:
		return fmt.Errorf("unsupported monitor capture mode %q: the monitor supports keylog/key only", c.CaptureMode)
	}
}

// Bytes serializes the configuration to JSON.
func (c *Config) Bytes() []byte {
	b, err := json.Marshal(c)
	if err != nil {
		return []byte{}
	}
	return b
}

// GetBPFFileName returns the monitor (exec watcher) bytecode asset.
func (c *Config) GetBPFFileName() string { return "monitor_kern.o" }

// GetCaptureMode returns the capture mode.
func (c *Config) GetCaptureMode() string { return c.CaptureMode }

// GetKeylogFile returns the keylog file path.
func (c *Config) GetKeylogFile() string { return c.KeylogFile }

// GetPcapFile returns the pcapng artifact path. The monitor writes none.
func (c *Config) GetPcapFile() string { return "" }
