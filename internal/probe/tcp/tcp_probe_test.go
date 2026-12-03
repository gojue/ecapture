// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package tcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"

	manager "github.com/gojue/ebpfmanager"
	"github.com/rs/zerolog"
)

func probeSections(m *manager.Manager) []string {
	var s []string
	for _, p := range m.Probes {
		s = append(s, p.Section)
	}
	sort.Strings(s)
	return s
}

// probeFuncs maps each program section to the function it must attach to and
// its program name in kern/tcp_kern.c.
var probeFuncs = map[string][2]string{
	"kprobe/tcp_sendmsg":    {"tcp_sendmsg", "tcp_sendmsg_entry"},
	"kretprobe/tcp_sendmsg": {"tcp_sendmsg", "tcp_sendmsg_ret"},
	"kprobe/tcp_recvmsg":    {"tcp_recvmsg", "tcp_recvmsg_entry"},
	"kretprobe/tcp_recvmsg": {"tcp_recvmsg", "tcp_recvmsg_ret"},
}

// checkManagerProbes builds the manager for direction and checks its probe
// sections (sorted) against want, each probe's attach target and program name,
// and that the event scratch map is declared.
func checkManagerProbes(t *testing.T, direction string, want []string) {
	t.Helper()
	cfg := NewConfig()
	cfg.Direction = direction
	p := &Probe{config: cfg}
	if err := p.setupManager(); err != nil {
		t.Fatalf("setupManager: %v", err)
	}
	got := probeSections(p.bpfManager)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("probe sections = %v, want %v", got, want)
	}
	for _, pr := range p.bpfManager.Probes {
		f, ok := probeFuncs[pr.Section]
		if !ok {
			t.Errorf("unexpected section %s", pr.Section)
			continue
		}
		if pr.AttachToFuncName != f[0] {
			t.Errorf("%s attaches to %q, want %s", pr.Section, pr.AttachToFuncName, f[0])
		}
		if pr.EbpfFuncName != f[1] {
			t.Errorf("%s EbpfFuncName = %q, want %q", pr.Section, pr.EbpfFuncName, f[1])
		}
	}
	// The scratch map that holds the 16 KiB event is declared with the others.
	found := false
	for _, m := range p.bpfManager.Maps {
		if m.Name == mapEventScratch {
			found = true
		}
	}
	if !found {
		t.Errorf("manager does not declare %s", mapEventScratch)
	}
}

var (
	sendSections = []string{"kprobe/tcp_sendmsg", "kretprobe/tcp_sendmsg"}
	recvSections = []string{"kprobe/tcp_recvmsg", "kretprobe/tcp_recvmsg"}
	allSections  = []string{"kprobe/tcp_recvmsg", "kprobe/tcp_sendmsg", "kretprobe/tcp_recvmsg", "kretprobe/tcp_sendmsg"}
)

func TestManagerProbesForDirectionSend(t *testing.T) {
	for _, tc := range []struct {
		direction string
		want      []string
	}{
		{DirectionSend, sendSections},
		// recv attaches no send probe (see TestManagerProbesForDirectionRecv).
		{DirectionRecv, recvSections},
		{DirectionBoth, allSections},
	} {
		t.Run(tc.direction, func(t *testing.T) { checkManagerProbes(t, tc.direction, tc.want) })
	}
}

// TestManagerProbesForDirectionRecv: recv attaches exactly the two tcp_recvmsg
// probes, both all four, send only the tcp_sendmsg pair.
func TestManagerProbesForDirectionRecv(t *testing.T) {
	for _, tc := range []struct {
		direction string
		want      []string
	}{
		{DirectionRecv, recvSections},
		{DirectionBoth, allSections},
		{DirectionSend, sendSections},
	} {
		t.Run(tc.direction, func(t *testing.T) { checkManagerProbes(t, tc.direction, tc.want) })
	}
}

// fakePortMap records what populateLocalPorts writes to tcp_local_ports.
type fakePortMap struct {
	keys []any
	vals []any
}

func (f *fakePortMap) Put(key, value interface{}) error {
	f.keys = append(f.keys, key)
	f.vals = append(f.vals, value)
	return nil
}

// TestLocalPortFilterPopulated: --local-port fills tcp_local_ports with uint16
// keys (host byte order, the kernel's skc_num) and value 1, and switches
// local_port_filter_enabled on; no ports writes nothing and leaves it off.
func TestLocalPortFilterPopulated(t *testing.T) {
	enabled := func(cfg *Config) uint64 {
		for _, e := range constantEditors(cfg, 0, 0) {
			if e.Name == "local_port_filter_enabled" {
				return e.Value.(uint64)
			}
		}
		t.Fatal("local_port_filter_enabled not set")
		return 0
	}

	cfg := NewConfig()
	cfg.Direction = DirectionRecv
	cfg.LocalPorts = []uint16{19200, 6060}
	m := &fakePortMap{}
	if err := populateLocalPorts(m, cfg.LocalPorts, nil); err != nil {
		t.Fatalf("populateLocalPorts: %v", err)
	}
	if len(m.keys) != 2 {
		t.Fatalf("wrote %d keys, want 2: %v", len(m.keys), m.keys)
	}
	for i, want := range []uint16{19200, 6060} {
		k, ok := m.keys[i].(uint16)
		if !ok || k != want {
			t.Errorf("key %d = %v (%T), want uint16 %d", i, m.keys[i], m.keys[i], want)
		}
		if v, ok := m.vals[i].(uint8); !ok || v != 1 {
			t.Errorf("value %d = %v (%T), want uint8 1", i, m.vals[i], m.vals[i])
		}
	}
	if got := enabled(cfg); got != 1 {
		t.Errorf("local_port_filter_enabled = %d, want 1", got)
	}

	empty := NewConfig()
	m = &fakePortMap{}
	if err := populateLocalPorts(m, empty.LocalPorts, nil); err != nil {
		t.Fatalf("populateLocalPorts(empty): %v", err)
	}
	if len(m.keys) != 0 {
		t.Errorf("empty LocalPorts wrote %v", m.keys)
	}
	if got := enabled(empty); got != 0 {
		t.Errorf("local_port_filter_enabled = %d with no ports, want 0", got)
	}
}

// TestRecvFlagsArgFromBTF: tcp_recvmsg's flags argument is the 4th parameter
// since Linux 5.19 (5 parameters; 4 on the 7.2 kernel of the manual run, whose
// BTF prototype has no addr_len) and the 5th before it (6 parameters, with
// nonblock 4th). The kernel's BTF prototype decides; without it, the version.
func TestRecvFlagsArgFromBTF(t *testing.T) {
	v := func(a, b, c int) uint32 { return uint32(a)<<16 | uint32(b)<<8 | uint32(c) }
	for _, tc := range []struct {
		name    string
		nparams int
		found   bool
		kv      uint32
		want    uint64
	}{
		{"btf 4 params (7.2: no addr_len)", 4, true, v(7, 2, 12), 0},
		{"btf 5 params", 5, true, v(5, 15, 0), 0},
		{"btf 6 params", 6, true, v(6, 1, 0), 1},
		{"no btf, 6.1", 0, false, v(6, 1, 0), 0},
		{"no btf, 5.19", 0, false, v(5, 19, 0), 0},
		{"no btf, 5.15", 0, false, v(5, 15, 0), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := recvFlagsArg5(tc.nparams, tc.found, tc.kv); got != tc.want {
				t.Errorf("recvFlagsArg5(%d, %v, %#x) = %d, want %d", tc.nparams, tc.found, tc.kv, got, tc.want)
			}
		})
	}
}

func TestConstantEditorsFromConfig(t *testing.T) {
	type want map[string]uint64
	for _, tc := range []struct {
		name     string
		cfg      func() *Config
		cgroupID uint64
		want     want
	}{
		{
			name:     "defaults",
			cfg:      NewConfig,
			cgroupID: 0,
			want: want{"capture_send": 1, "capture_recv": 1, "dst_filter_enabled": 0,
				"local_port_filter_enabled": 0, "target_cgroup_id": 0},
		},
		{
			name: "send with dst and cgroup",
			cfg: func() *Config {
				c := NewConfig()
				c.Direction = DirectionSend
				c.DstFilters = []string{"127.0.0.1:19200"}
				return c
			},
			cgroupID: 4242,
			want: want{"capture_send": 1, "capture_recv": 0, "dst_filter_enabled": 1,
				"local_port_filter_enabled": 0, "target_cgroup_id": 4242},
		},
		{
			name: "recv with dst-host and local ports",
			cfg: func() *Config {
				c := NewConfig()
				c.Direction = DirectionRecv
				c.DstHosts = []string{"bench.local:19200"}
				c.LocalPorts = []uint16{19200}
				return c
			},
			cgroupID: 7,
			want: want{"capture_send": 0, "capture_recv": 1, "dst_filter_enabled": 1,
				"local_port_filter_enabled": 1, "target_cgroup_id": 7},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eds := constantEditors(tc.cfg(), tc.cgroupID, 0)
			got := map[string]uint64{}
			for _, e := range eds {
				v, ok := e.Value.(uint64)
				if !ok {
					t.Fatalf("%s value is %T, want uint64", e.Name, e.Value)
				}
				if _, dup := got[e.Name]; dup {
					t.Fatalf("%s set twice", e.Name)
				}
				got[e.Name] = v
			}
			for name, w := range tc.want {
				g, ok := got[name]
				if !ok {
					// dst_filter_enabled may be left at its object default (0).
					if name == "dst_filter_enabled" && w == 0 {
						continue
					}
					t.Errorf("%s not set, want %d", name, w)
					continue
				}
				if g != w {
					t.Errorf("%s = %d, want %d", name, g, w)
				}
			}
		})
	}
}

// fakeDrops returns successive per-CPU sums, one per call.
type fakeDrops struct {
	sums []uint64
	i    int
}

func (f *fakeDrops) read() (uint64, error) {
	if f.i >= len(f.sums) {
		return 0, errors.New("no more samples")
	}
	v := f.sums[f.i]
	f.i++
	return v, nil
}

func TestDropsPollerLogsSamplesLost(t *testing.T) {
	var buf bytes.Buffer
	log := zerolog.New(&buf)
	f := &fakeDrops{sums: []uint64{0, 0, 3, 3, 3, 10, 10}}
	d := newDropsPoller(f.read, log)
	for range f.sums {
		d.poll()
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if buf.Len() == 0 {
		lines = nil
	}
	if len(lines) != 2 {
		t.Fatalf("got %d log lines, want 2 (one per increase):\n%s", len(lines), buf.String())
	}
	for i, wantLost := range []uint64{3, 7} {
		var rec struct {
			Level   string `json:"level"`
			Message string `json:"message"`
			Lost    uint64 `json:"lost_samples"`
		}
		if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
			t.Fatalf("line %d is not JSON: %v: %s", i, err, lines[i])
		}
		// Same text as the base perf reader's loss warning, which tcap matches on
		// "samples lost" to taint the affected connections.
		if rec.Message != "Perf buffer full, samples lost" {
			t.Errorf("line %d message = %q", i, rec.Message)
		}
		if !strings.Contains(rec.Message, "samples lost") {
			t.Errorf("line %d lacks \"samples lost\"", i)
		}
		if rec.Level != "warn" {
			t.Errorf("line %d level = %q, want warn", i, rec.Level)
		}
		if rec.Lost != wantLost {
			t.Errorf("line %d lost_samples = %d, want %d", i, rec.Lost, wantLost)
		}
	}

	// A read error is not a loss and logs nothing more.
	buf.Reset()
	d.poll() // fake is exhausted: error
	if buf.Len() != 0 && strings.Contains(buf.String(), "samples lost") {
		t.Errorf("read error logged a loss: %s", buf.String())
	}
}
