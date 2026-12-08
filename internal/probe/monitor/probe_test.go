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
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf/perf"

	"github.com/gojue/ecapture/v2/internal/probe/base"
)

func newExecTestProbe() *Probe {
	return &Probe{BaseProbe: base.NewBaseProbe("monitor-test")}
}

func TestHandleExecRecordLostSamples(t *testing.T) {
	p := newExecTestProbe()
	pid, ok := p.handleExecRecord(perf.Record{LostSamples: 3})
	if ok || pid != 0 {
		t.Fatalf("got (%d, %v), want (0, false)", pid, ok)
	}
}

func TestHandleExecRecordDecodesPidAndComm(t *testing.T) {
	p := newExecTestProbe()
	raw := make([]byte, 24)
	binary.LittleEndian.PutUint32(raw[0:4], 4242)
	copy(raw[8:], "curl\x00junk")
	pid, ok := p.handleExecRecord(perf.Record{RawSample: raw})
	if !ok || pid != 4242 {
		t.Fatalf("got (%d, %v), want (4242, true)", pid, ok)
	}
	// Eight bytes (pid only, no comm) is still valid.
	pid, ok = p.handleExecRecord(perf.Record{RawSample: raw[:8]})
	if !ok || pid != 4242 {
		t.Fatalf("short-comm got (%d, %v), want (4242, true)", pid, ok)
	}
}

func TestHandleExecRecordShort(t *testing.T) {
	p := newExecTestProbe()
	for _, n := range []int{0, 4, 7} {
		if pid, ok := p.handleExecRecord(perf.Record{RawSample: make([]byte, n)}); ok || pid != 0 {
			t.Fatalf("len %d: got (%d, %v), want (0, false)", n, pid, ok)
		}
	}
}

// Perf may append alignment padding after struct monitor_exec_event.
func TestHandleExecRecordAcceptsPadding(t *testing.T) {
	p := newExecTestProbe()
	raw := make([]byte, 32)
	binary.LittleEndian.PutUint32(raw[0:4], 77)
	copy(raw[8:], "sshd")
	if pid, ok := p.handleExecRecord(perf.Record{RawSample: raw}); !ok || pid != 77 {
		t.Fatalf("got (%d, %v), want (77, true)", pid, ok)
	}
}
