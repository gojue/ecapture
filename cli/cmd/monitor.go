//go:build !ecap_android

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

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/gojue/ecapture/v2/internal/factory"
	monitorProbe "github.com/gojue/ecapture/v2/internal/probe/monitor"
)

var monitorConfig = monitorProbe.NewConfig()

// monitorCmd watches exec events and attaches keylog uprobes to newly
// discovered TLS processes.
var monitorCmd = &cobra.Command{
	Use:   "monitor",
	Short: "Auto-discover TLS processes and capture their session keys",
	Long: `Watch process exec events and attach keylog uprobes to every process that
uses OpenSSL/BoringSSL (libssl.so) or Go crypto/tls, writing one NSS key log
for all of them. Processes already running are scanned at startup.

Attachments are global per file and deduplicated by the (device, inode)
identity of the mapped file, so processes and containers sharing a library
share one set of uprobes, while a container shipping its own copy of a
library at the same path is attached separately. Processes whose libraries
are not mapped yet at exec time are retried after 100 ms, 500 ms and 2 s.
Libraries loaded later with dlopen() are only found by --rescan-interval,
which also detaches files that no live process has mapped for two rescans.

The monitor captures session keys only: it never captures payloads. Exec
pids are read from the host's /proc, so run it in the host PID namespace.`,
	Example: `ecapture monitor --keylogfile host.keys
ecapture monitor --keylogfile host.keys --rescan-interval 30
ecapture monitor --keylogfile host.keys --scan-initial=false --output tcp://collector:9000`,
	RunE: monitorCommandFunc,
}

func init() {
	monitorCmd.PersistentFlags().StringVarP(&monitorConfig.CaptureMode, "model", "m", "keylog", "Capture mode; the monitor supports only keylog (alias key)")
	monitorCmd.PersistentFlags().StringVarP(&monitorConfig.KeylogFile, "keylogfile", "k", "", "Write the session keys of every discovered process to this NSS key log file (required)")
	monitorCmd.PersistentFlags().BoolVar(&monitorConfig.ScanInitial, "scan-initial", true, "Attach to processes already running when the monitor starts")
	monitorCmd.PersistentFlags().IntVar(&monitorConfig.RescanIntervalSec, "rescan-interval", 0, "Re-scan /proc every N seconds to find missed processes and detach files no process maps anymore (0 disables)")
	monitorCmd.PersistentFlags().IntVar(&monitorConfig.EnginePerCpuMapSizeKB, "engine-mapsize", monitorProbe.DefaultEnginePerCpuMapSizeKB, "Per-CPU perf buffer size in KB for the exec watcher and each keylog engine (independent of --mapsize)")
	rootCmd.AddCommand(monitorCmd)
}

func monitorCommandFunc(_ *cobra.Command, _ []string) error {
	return runConfiguredProbe(factory.ProbeTypeMonitor, monitorConfig)
}
