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

import "testing"

func TestEvent_TruncatePayload(t *testing.T) {
	event := &Event{Len: 8, Alllen: 8}
	copy(event.Query[:], []byte("SELECT 1"))

	event.TruncatePayload(0)
	if event.Len != 8 {
		t.Fatalf("TruncatePayload(0) changed Len to %d", event.Len)
	}

	event.TruncatePayload(6)
	if event.Len != 6 {
		t.Fatalf("Len = %d, want 6", event.Len)
	}
	if got := event.GetQuery(); got != "SELECT" {
		t.Fatalf("GetQuery() = %q, want SELECT", got)
	}
	if event.Alllen != 8 {
		t.Fatalf("Alllen = %d, want the original total length 8", event.Alllen)
	}

	event.TruncatePayload(100)
	if event.Len != 6 {
		t.Fatalf("larger limit changed Len to %d", event.Len)
	}
}
