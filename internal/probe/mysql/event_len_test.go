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

package mysql

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// mysqlSample encodes a kernel data_t record (pid, timestamp, query[256],
// alllen, len, comm[16], retval) with the given Len, followed by pad bytes of
// trailing perf alignment.
func mysqlSample(t *testing.T, queryLen uint64, pad int) []byte {
	t.Helper()
	ev := &Event{Pid: 1, Timestamp: 2, Alllen: 8, Len: queryLen, Retval: DispatchCommandSuccess}
	copy(ev.Query[:], "SELECT 1")
	copy(ev.Comm[:], "mysqld")
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, ev); err != nil {
		t.Fatal(err)
	}
	buf.Write(make([]byte, pad))
	return buf.Bytes()
}

func TestEventDecodePaddedSample(t *testing.T) {
	ev := &Event{}
	if err := ev.DecodeFromBytes(mysqlSample(t, 8, 7)); err != nil {
		t.Fatalf("DecodeFromBytes: %v", err)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := ev.GetQuery(); got != "SELECT 1" {
		t.Fatalf("GetQuery = %q, want %q", got, "SELECT 1")
	}
}

func TestEventDecodeShortSample(t *testing.T) {
	raw := mysqlSample(t, 8, 0)
	for _, n := range []int{0, 15, 16 + MaxDataSize, len(raw) - 1} {
		if err := (&Event{}).DecodeFromBytes(raw[:n]); err == nil {
			t.Errorf("DecodeFromBytes(%d bytes) succeeded, want error", n)
		}
	}
}

func TestEventOversizedLenDoesNotPanic(t *testing.T) {
	raw := mysqlSample(t, 1<<40, 7)
	ev := &Event{}
	if err := ev.DecodeFromBytes(raw); err != nil {
		t.Fatalf("DecodeFromBytes: %v", err)
	}
	// String is evaluated by the reader's debug log before the dispatcher
	// validates the event, so it must not slice past the array.
	_ = ev.String()
	_ = ev.StringHex()
	if got := ev.GetQuery(); got != "SELECT 1" {
		t.Fatalf("GetQuery = %q, want %q", got, "SELECT 1")
	}
	if err := ev.Validate(); err == nil {
		t.Fatal("Validate accepted Len > MaxDataSize")
	}
}
