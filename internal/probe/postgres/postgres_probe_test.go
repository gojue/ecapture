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

package postgres

import (
	"encoding/hex"
	"strings"
	"testing"

	manager "github.com/gojue/ebpfmanager"
)

type recordingCloser struct{ closed int }

func (c *recordingCloser) Close() error {
	c.closed++
	return nil
}

// A manager that fails to stop (here: never initialized, as after a failed
// Start) must not make Close skip BaseProbe.Close, and Close stays repeatable.
func TestCloseCallsBaseCloseOnManagerError(t *testing.T) {
	probe := NewProbe()
	probe.bpfManager = &manager.Manager{}
	reader := &recordingCloser{}
	probe.TrackReader(reader)

	for i := 0; i < 2; i++ {
		if err := probe.Close(); err != nil {
			t.Fatalf("Close() #%d returned error: %v", i+1, err)
		}
		if reader.closed != 1 {
			t.Fatalf("after Close() #%d tracked reader closed %d times, want 1", i+1, reader.closed)
		}
	}
	if probe.bpfManager != nil {
		t.Fatal("bpfManager should be released after Close")
	}
}

// StringHex must cover the whole query, not only its first 32 bytes, and
// stop at the terminating NUL like String does.
func TestStringHexIncludesFullQuery(t *testing.T) {
	query := "SELECT id, name, email FROM customers WHERE id = 42"
	e := &Event{}
	copy(e.Query[:], query)
	e.Query[len(e.Query)-1] = 0xab // stale byte after the NUL

	got := e.StringHex()
	want := "Query=" + hex.EncodeToString([]byte(query)) + " "
	if !strings.Contains(got, want) {
		t.Fatalf("StringHex() = %q, want it to contain %q", got, want)
	}
	if strings.Contains(got, "ab Comm=") {
		t.Fatalf("StringHex() dumped bytes after the query terminator: %q", got)
	}
}
