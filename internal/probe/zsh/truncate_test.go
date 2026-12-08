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

package zsh

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestEvent_TruncatePayload(t *testing.T) {
	event := &Event{}
	copy(event.Line[:], []byte("ls -la\x00"))

	event.TruncatePayload(0)
	if got := unix.ByteSliceToString(event.Line[:]); got != "ls -la" {
		t.Fatalf("TruncatePayload(0) changed line to %q", got)
	}

	event.TruncatePayload(2)
	if got := unix.ByteSliceToString(event.Line[:]); got != "ls" {
		t.Fatalf("line = %q, want ls", got)
	}

	event.TruncatePayload(100)
	if got := unix.ByteSliceToString(event.Line[:]); got != "ls" {
		t.Fatalf("larger limit changed line to %q", got)
	}
}
