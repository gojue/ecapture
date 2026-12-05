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

package openssl

import (
	"testing"

	"golang.org/x/sys/unix"
)

// A sock that is seen again for the same PID under another fd used to remove
// the PID's only entry (and with it the per-PID map) right before the new
// entry was stored, which panicked with "assignment to entry in nil map".
func TestConnectionCacheObserveSameSockNewFD(t *testing.T) {
	var cache connectionCache
	event := &ConnDataEvent{Tuple: "first"}
	event.Pid, event.Fd, event.Sock, event.Family = 100, 5, 0xabc, unix.AF_INET
	cache.observe(event)

	again := *event
	again.Fd = 6
	again.Tuple = "second"
	cache.observe(&again)

	if _, ok := cache.lookup(100, 5); ok {
		t.Fatal("stale fd entry is still present")
	}
	info, ok := cache.lookup(100, 6)
	if !ok || info.tuple != "second" || info.sock != 0xabc {
		t.Fatalf("new fd entry missing or wrong: %+v ok=%v", info, ok)
	}
}
