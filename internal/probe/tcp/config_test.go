// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package tcp

import (
	"strings"
	"testing"

	"github.com/gojue/ecapture/v2/internal/probe/bytecode"
)

func TestConfigValidateDirection(t *testing.T) {
	if got := NewConfig().Direction; got != DirectionBoth {
		t.Fatalf("default Direction = %q, want %q", got, DirectionBoth)
	}
	for _, tc := range []struct {
		direction string
		ok        bool
	}{
		{DirectionSend, true},
		{DirectionRecv, true},
		{DirectionBoth, true},
		{"BOTH", false},
		{"x", false},
		{"", false},
	} {
		t.Run("direction="+tc.direction, func(t *testing.T) {
			cfg := NewConfig()
			cfg.Direction = tc.direction
			err := cfg.Validate()
			if tc.ok && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("Validate() accepted an invalid direction")
			}
		})
	}
}

func TestConfigValidatesDstAndLocalPort(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*Config)
		valid bool
	}{
		{name: "nothing set (capture all in cgroup)", edit: func(*Config) {}, valid: true},
		{name: "valid dst, host and ports", edit: func(c *Config) {
			c.DstFilters = []string{"10.0.0.1:443", "[2001:db8::1]:9200"}
			c.DstHosts = []string{"search.internal:9200"}
			c.LocalPorts = []uint16{19200, 6060}
		}, valid: true},
		{name: "dst without port", edit: func(c *Config) { c.DstFilters = []string{"10.0.0.1"} }},
		{name: "dst is a hostname", edit: func(c *Config) { c.DstFilters = []string{"search.internal:9200"} }},
		{name: "dst port out of range", edit: func(c *Config) { c.DstFilters = []string{"10.0.0.1:70000"} }},
		{name: "dst-host is an IP", edit: func(c *Config) { c.DstHosts = []string{"10.0.0.1:443"} }},
		{name: "dst-host without port", edit: func(c *Config) { c.DstHosts = []string{"search.internal"} }},
		{name: "local port zero", edit: func(c *Config) { c.LocalPorts = []uint16{19200, 0} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewConfig()
			tc.edit(cfg)
			err := cfg.Validate()
			if tc.valid && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			if !tc.valid && err == nil {
				t.Fatal("Validate() accepted an invalid config")
			}
		})
	}
}

// TestValidateRejectsDstWithLocalPortUnlessBoth: --dst/--dst-host select
// client-side sockets by their remote address, --local-port server-side sockets
// by their local port; one socket never matches both, so together they are
// accepted only with --direction both (sends filtered by dst, receives by local
// port).
func TestValidateRejectsDstWithLocalPortUnlessBoth(t *testing.T) {
	for _, tc := range []struct {
		name      string
		direction string
		dst, host []string
		ports     []uint16
		wantErr   bool
	}{
		{"dst+port send", DirectionSend, []string{"127.0.0.1:19200"}, nil, []uint16{19200}, true},
		{"dst+port recv", DirectionRecv, []string{"127.0.0.1:19200"}, nil, []uint16{19200}, true},
		{"dst-host+port recv", DirectionRecv, nil, []string{"bench.local:19200"}, []uint16{19200}, true},
		{"dst-host+port send", DirectionSend, nil, []string{"bench.local:19200"}, []uint16{19200}, true},
		{"dst+port both", DirectionBoth, []string{"127.0.0.1:19200"}, nil, []uint16{19200}, false},
		{"dst-host+port both", DirectionBoth, nil, []string{"bench.local:19200"}, []uint16{19200}, false},
		{"dst only send", DirectionSend, []string{"127.0.0.1:19200"}, nil, nil, false},
		{"port only recv", DirectionRecv, nil, nil, []uint16{19200}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.Direction = tc.direction
			cfg.DstFilters, cfg.DstHosts, cfg.LocalPorts = tc.dst, tc.host, tc.ports
			err := cfg.Validate()
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Validate() accepted dst together with --local-port")
			}
			for _, flag := range []string{"--dst", "--local-port", "--direction both"} {
				if !strings.Contains(err.Error(), flag) {
					t.Errorf("error %q does not name %s", err, flag)
				}
			}
		})
	}
}

// TestBytecodeAssetKeys pins GetBPFFileName to the gotls naming rule: the config
// names the generic object and the bytecode selector adds _core / _noncore.
func TestBytecodeAssetKeys(t *testing.T) {
	base := "bytecode/" + NewConfig().GetBPFFileName()
	for _, tt := range []struct {
		mode bytecode.Mode
		want string
	}{{bytecode.ModeCore, "bytecode/tcp_kern_core.o"}, {bytecode.ModeNonCore, "bytecode/tcp_kern_noncore.o"}} {
		got, err := bytecode.AssetName(base, tt.mode)
		if err != nil {
			t.Fatalf("AssetName() error = %v", err)
		}
		if got != tt.want {
			t.Fatalf("AssetName() = %q, want %q", got, tt.want)
		}
	}
}
