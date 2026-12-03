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
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gojue/ecapture/v2/internal/factory"
	tcpProbe "github.com/gojue/ecapture/v2/internal/probe/tcp"
)

var tcpConfig = tcpProbe.NewConfig()

// tcpCmd represents the tcp command.
var tcpCmd = &cobra.Command{
	Use:   "tcp",
	Short: "Capture plaintext TCP payloads sent and received by local processes",
	Long: `Trace tcp_sendmsg and tcp_recvmsg (fentry/fexit when the kernel supports them, else
kprobes; see --hook) and print each payload with the same text preamble as the gotls command.
Filter by destination (--dst, --dst-host), local port (--local-port), direction and cgroup.
A call larger than 16 KiB is split into events numbered by Seg, with Last:1 on the one that
ends the call; a segment never spans two iovecs, so a non-final segment may be shorter than
16 KiB. Use Last/Seg, not segment size, to find call boundaries.`,
	Example: `ecapture tcp --cgroup_path /sys/fs/cgroup/app --local-port 9200 --direction recv
ecapture tcp --dst 10.0.0.1:9200 --dst-host search.internal:9200 --direction send`,
	RunE: tcpCommandFunc,
}

func init() {
	bindTCPFlags(tcpCmd, tcpConfig)
	rootCmd.AddCommand(tcpCmd)
}

// bindTCPFlags binds the tcp command's flags to cfg (and the shared cgroup and
// perf-reorder settings to globalConf, as gotls does).
func bindTCPFlags(cmd *cobra.Command, cfg *tcpProbe.Config) {
	flags := cmd.PersistentFlags()
	flags.BoolVar(&globalConf.PerfReorder, "perf-reorder", false, perfReorderHelp)
	flags.UintVar(&globalConf.PerfReorderLagMs, "perf-reorder-lag-ms", 10, perfReorderLagHelp)
	flags.StringVar(&globalConf.CGroupPath, "cgroup_path", "", tlsCgroupHelp)
	flags.StringSliceVar(&cfg.DstFilters, "dst", nil, "Capture only connections to this remote ip:port (repeatable)")
	flags.StringSliceVar(&cfg.DstHosts, "dst-host", nil, "Capture only connections to this remote name:port, re-resolved periodically since its IPs may change (repeatable)")
	flags.DurationVar(&cfg.DstResolveInterval, "dst-resolve-interval", 60*time.Second, "Re-resolve --dst-host at this interval (0 = resolve once at start)")
	flags.Var(&uint16SliceValue{ports: &cfg.LocalPorts}, "local-port", "Capture only sockets with this local port (repeatable)")
	flags.StringVar(&cfg.Direction, "direction", tcpProbe.DirectionBoth, "Capture direction: send, recv or both")
	flags.StringVar(&cfg.Hook, "hook", tcpProbe.HookAuto, "Hook type: auto (fexit when the kernel supports it, else kprobe), kprobe or fexit (fail if unsupported)")
}

// tcpCommandFunc executes the "tcp" command.
func tcpCommandFunc(command *cobra.Command, args []string) error {
	return runConfiguredProbe(factory.ProbeTypeTCP, tcpConfig)
}

// uint16SliceValue is a repeatable (and comma-separated) uint16 flag; pflag has
// no uint16 slice type.
type uint16SliceValue struct {
	ports *[]uint16
}

func (v *uint16SliceValue) Set(s string) error {
	for _, part := range strings.Split(s, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(part), 10, 16)
		if err != nil {
			return fmt.Errorf("invalid port %q: %w", part, err)
		}
		*v.ports = append(*v.ports, uint16(n))
	}
	return nil
}

func (v *uint16SliceValue) String() string {
	if v.ports == nil {
		return "[]"
	}
	parts := make([]string, len(*v.ports))
	for i, p := range *v.ports {
		parts[i] = strconv.FormatUint(uint64(p), 10)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func (v *uint16SliceValue) Type() string { return "uint16Slice" }
