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

package gotls

import "testing"

func TestGoTLSDataEvent_TruncatePayload(t *testing.T) {
	event := &GoTLSDataEvent{DataLen: 6, Data: []byte("abcdef")}

	event.TruncatePayload(0)
	if event.DataLen != 6 {
		t.Fatalf("TruncatePayload(0) changed DataLen to %d", event.DataLen)
	}

	event.TruncatePayload(3)
	if event.DataLen != 3 {
		t.Fatalf("DataLen = %d, want 3", event.DataLen)
	}
	if got := string(event.GetData()); got != "abc" {
		t.Fatalf("GetData() = %q, want abc", got)
	}

	event.TruncatePayload(100)
	if event.DataLen != 3 {
		t.Fatalf("larger limit changed DataLen to %d", event.DataLen)
	}
}
