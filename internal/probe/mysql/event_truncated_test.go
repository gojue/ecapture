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
	"strings"
	"testing"
)

// TestEventDecodeTruncatedQuery decodes a data_t record shaped like the one
// mysql57_query now emits for a query longer than MAX_DATA_SIZE_MYSQL:
// alllen carries the full query length and len is clamped to the buffer.
func TestEventDecodeTruncatedQuery(t *testing.T) {
	query := strings.Repeat("x", MaxDataSize)
	src := &Event{Pid: 7, Timestamp: 9, Alllen: 1000, Len: MaxDataSize, Retval: DispatchCommandSuccess}
	copy(src.Query[:], query)
	copy(src.Comm[:], "mysqld")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, src); err != nil {
		t.Fatal(err)
	}
	// data_t is 313 bytes; perf adds trailing alignment padding.
	if buf.Len() != 8+8+MaxDataSize+8+8+16+1 {
		t.Fatalf("encoded size %d does not match kernel data_t", buf.Len())
	}
	buf.Write(make([]byte, 7))

	ev := &Event{}
	if err := ev.DecodeFromBytes(buf.Bytes()); err != nil {
		t.Fatalf("DecodeFromBytes: %v", err)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if ev.GetTotalQueryLen() != 1000 || ev.GetQueryLen() != MaxDataSize {
		t.Fatalf("lengths = %d/%d, want %d/1000", ev.GetQueryLen(), ev.GetTotalQueryLen(), MaxDataSize)
	}
	if !ev.IsTruncated() {
		t.Fatal("IsTruncated = false, want true")
	}
	if got := ev.GetQuery(); got != query {
		t.Fatalf("GetQuery returned %d bytes, want %d", len(got), len(query))
	}
}
