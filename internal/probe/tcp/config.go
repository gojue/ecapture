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

package tcp

import (
	"fmt"
	"time"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/probe/dstfilter"
)

// Capture directions accepted by --direction.
const (
	DirectionSend = "send" // tcp_sendmsg only (Type:WRITE events)
	DirectionRecv = "recv" // tcp_recvmsg only (Type:READ events)
	DirectionBoth = "both"
)

// Config extends BaseConfig with the plaintext TCP payload probe's filters.
type Config struct {
	*config.BaseConfig

	// DstFilters restricts capture to connections whose remote "ip:port" is listed,
	// enforced in the eBPF program before any payload is copied. Empty disables it.
	DstFilters []string `json:"dst_filters"`

	// DstHosts is like DstFilters for "name:port" destinations, resolved via DNS at
	// start and re-resolved every DstResolveInterval (IPs are only ever added).
	DstHosts []string `json:"dst_hosts"`

	// DstResolveInterval is how often DstHosts are re-resolved; 0 resolves once.
	DstResolveInterval time.Duration `json:"dst_resolve_interval"`

	// LocalPorts restricts capture to sockets whose local port is listed (e.g. the
	// port a server listens on). Empty disables it.
	LocalPorts []uint16 `json:"local_ports"`

	// Direction selects which side is captured: send, recv or both (default).
	Direction string `json:"direction"`

	// Hook selects how tcp_sendmsg/tcp_recvmsg are hooked: auto (default: fexit
	// when the kernel supports it, else kprobe), kprobe or fexit (see hook.go).
	Hook string `json:"hook"`
}

// NewConfig creates a tcp probe configuration with default values.
func NewConfig() *Config {
	return &Config{
		BaseConfig: config.NewBaseConfig(),
		Direction:  DirectionBoth,
		Hook:       HookAuto,
	}
}

// Validate validates the tcp probe configuration. No dst filter or local port is
// required: without them the probe captures every TCP payload that passes the
// pid/uid/cgroup filters.
func (c *Config) Validate() error {
	if err := c.BaseConfig.ValidateTextOutput(); err != nil {
		return errors.Wrap(errors.ErrCodeConfigValidation, "base config validation failed", err)
	}

	switch c.Direction {
	case DirectionSend, DirectionRecv, DirectionBoth:
	default:
		return fmt.Errorf("invalid --direction %q (want %s, %s or %s)", c.Direction, DirectionSend, DirectionRecv, DirectionBoth)
	}

	switch c.Hook {
	case HookAuto, HookKprobe, HookFexit:
	default:
		return fmt.Errorf("invalid --hook %q (want %s, %s or %s)", c.Hook, HookAuto, HookKprobe, HookFexit)
	}

	for _, d := range c.DstFilters {
		if _, err := dstfilter.ParseDst(d); err != nil {
			return err
		}
	}
	for _, h := range c.DstHosts {
		if _, _, err := dstfilter.ParseHost(h); err != nil {
			return err
		}
	}
	for _, p := range c.LocalPorts {
		if p == 0 {
			return fmt.Errorf("invalid --local-port 0")
		}
	}
	// --dst/--dst-host select client-side sockets (by remote address), --local-port
	// server-side ones (by local port): no socket matches both. Together they mean
	// "sends filtered by dst, receives by local port", which needs both directions.
	if len(c.DstFilters)+len(c.DstHosts) > 0 && len(c.LocalPorts) > 0 && c.Direction != DirectionBoth {
		return fmt.Errorf("--dst/--dst-host together with --local-port needs --direction both "+
			"(sends are filtered by --dst, receives by --local-port); got --direction %s", c.Direction)
	}
	return nil
}

// CaptureSend reports whether tcp_sendmsg payloads are captured.
func (c *Config) CaptureSend() bool {
	return c.Direction == DirectionSend || c.Direction == DirectionBoth
}

// CaptureRecv reports whether tcp_recvmsg payloads are captured.
func (c *Config) CaptureRecv() bool {
	return c.Direction == DirectionRecv || c.Direction == DirectionBoth
}

// GetBPFFileName returns the eBPF object file name. As for gotls, this is the
// generic name; the bytecode selector resolves it to tcp_kern_core.o or
// tcp_kern_noncore.o.
func (c *Config) GetBPFFileName() string {
	return "tcp_kern.o"
}
