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

package nspr

import "testing"

func TestTLSDataEvent_TruncatePayload(t *testing.T) {
	event := &TLSDataEvent{DataLen: 10}
	copy(event.Data[:], []byte("0123456789"))

	event.TruncatePayload(0)
	if event.DataLen != 10 {
		t.Fatalf("TruncatePayload(0) changed DataLen to %d", event.DataLen)
	}

	event.TruncatePayload(4)
	if event.DataLen != 4 {
		t.Fatalf("DataLen = %d, want 4", event.DataLen)
	}
	if got := string(event.GetData()); got != "0123" {
		t.Fatalf("GetData() = %q, want 0123", got)
	}

	event.TruncatePayload(100)
	if event.DataLen != 4 {
		t.Fatalf("larger limit changed DataLen to %d", event.DataLen)
	}
}
