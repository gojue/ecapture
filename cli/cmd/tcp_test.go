// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"reflect"
	"testing"
	"time"

	"github.com/spf13/cobra"

	tcpProbe "github.com/gojue/ecapture/v2/internal/probe/tcp"
)

// TestTcpCmdFlags parses the tcp flag set into a throwaway Config through the same
// bindTCPFlags the real command uses, so the package-level tcpConfig (bound to
// tcpCmd) is left untouched for other tests.
func TestTcpCmdFlags(t *testing.T) {
	sub, _, err := rootCmd.Find([]string{"tcp"})
	if err != nil || sub != tcpCmd {
		t.Fatalf("rootCmd.Find(tcp) = %q, %v; want tcpCmd", sub.Name(), err)
	}
	for _, name := range []string{"dst", "dst-host", "dst-resolve-interval", "cgroup_path", "perf-reorder", "perf-reorder-lag-ms", "local-port", "direction"} {
		if tcpCmd.PersistentFlags().Lookup(name) == nil {
			t.Errorf("tcp command has no --%s flag", name)
		}
	}
	if tcpCmd.InheritedFlags().Lookup("output") == nil {
		t.Error("tcp command does not inherit the shared --output flag")
	}

	cfg := tcpProbe.NewConfig()
	cmd := &cobra.Command{Use: "tcp"}
	bindTCPFlags(cmd, cfg)
	args := []string{"--direction", "recv", "--local-port", "19200", "--local-port", "6060", "--dst", "10.0.0.1:443", "--dst-host", "a.b:443"}
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatalf("ParseFlags(%v): %v", args, err)
	}
	if cfg.Direction != "recv" {
		t.Errorf("Direction = %q, want recv", cfg.Direction)
	}
	if want := []uint16{19200, 6060}; !reflect.DeepEqual(cfg.LocalPorts, want) {
		t.Errorf("LocalPorts = %v, want %v", cfg.LocalPorts, want)
	}
	if want := []string{"10.0.0.1:443"}; !reflect.DeepEqual(cfg.DstFilters, want) {
		t.Errorf("DstFilters = %v, want %v", cfg.DstFilters, want)
	}
	if want := []string{"a.b:443"}; !reflect.DeepEqual(cfg.DstHosts, want) {
		t.Errorf("DstHosts = %v, want %v", cfg.DstHosts, want)
	}
	if cfg.DstResolveInterval != 60*time.Second {
		t.Errorf("DstResolveInterval = %s, want 1m0s default", cfg.DstResolveInterval)
	}

	defaults := tcpProbe.NewConfig()
	dcmd := &cobra.Command{Use: "tcp"}
	bindTCPFlags(dcmd, defaults)
	if err := dcmd.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	if defaults.Direction != "both" || len(defaults.LocalPorts) != 0 {
		t.Errorf("defaults: Direction = %q, LocalPorts = %v; want both, none", defaults.Direction, defaults.LocalPorts)
	}

	bad := &cobra.Command{Use: "tcp"}
	bindTCPFlags(bad, tcpProbe.NewConfig())
	if err := bad.ParseFlags([]string{"--local-port", "70000"}); err == nil {
		t.Error("--local-port 70000 was accepted")
	}
}

// TestTcpCmdHookFlag: --hook parses into Config.Hook (default auto) and Validate
// rejects an unknown route.
func TestTcpCmdHookFlag(t *testing.T) {
	if tcpCmd.PersistentFlags().Lookup("hook") == nil {
		t.Fatal("tcp command has no --hook flag")
	}
	for _, tc := range []struct {
		args []string
		want string
		ok   bool
	}{
		{nil, "auto", true},
		{[]string{"--hook", "kprobe"}, "kprobe", true},
		{[]string{"--hook", "fexit"}, "fexit", true},
		{[]string{"--hook", "auto"}, "auto", true},
		{[]string{"--hook", "bogus"}, "bogus", false},
	} {
		cfg := tcpProbe.NewConfig()
		cmd := &cobra.Command{Use: "tcp"}
		bindTCPFlags(cmd, cfg)
		if err := cmd.ParseFlags(tc.args); err != nil {
			t.Fatalf("ParseFlags(%v): %v", tc.args, err)
		}
		if cfg.Hook != tc.want {
			t.Errorf("%v: Hook = %q, want %q", tc.args, cfg.Hook, tc.want)
		}
		if err := cfg.Validate(); (err == nil) != tc.ok {
			t.Errorf("%v: Validate() = %v, want ok=%v", tc.args, err, tc.ok)
		}
	}
}
