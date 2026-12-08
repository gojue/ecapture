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
	"testing"
	"time"
)

// fakeClock is an injectable time source for boundedCache.now.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

func TestBoundedCachePutGetDelete(t *testing.T) {
	c := newBoundedCache[string, int](8)
	if _, ok := c.get("a"); ok {
		t.Fatal("get on empty cache hit")
	}
	c.put("a", 1, 0)
	c.put("b", 2, 0)
	if v, ok := c.get("a"); !ok || v != 1 {
		t.Fatalf("get(a) = %d, %v", v, ok)
	}
	c.put("a", 3, 0)
	if v, _ := c.get("a"); v != 3 {
		t.Fatalf("overwrite: get(a) = %d, want 3", v)
	}
	c.delete("a")
	if _, ok := c.get("a"); ok {
		t.Fatal("get after delete hit")
	}
	if c.len() != 1 {
		t.Fatalf("len = %d, want 1", c.len())
	}
}

func TestBoundedCacheClearsAtMax(t *testing.T) {
	c := newBoundedCache[int, int](3)
	for i := range 3 {
		c.put(i, i, 0)
	}
	// Overwriting an existing key at the limit must not clear.
	c.put(2, 20, 0)
	if c.len() != 3 {
		t.Fatalf("len after overwrite = %d, want 3", c.len())
	}
	// A new key at the limit clears everything, then inserts.
	c.put(99, 99, 0)
	if c.len() != 1 {
		t.Fatalf("len after overflow = %d, want 1", c.len())
	}
	if v, ok := c.get(99); !ok || v != 99 {
		t.Fatalf("get(99) = %d, %v", v, ok)
	}
	if _, ok := c.get(0); ok {
		t.Fatal("old entry survived the clear")
	}
}

func TestBoundedCacheTTL(t *testing.T) {
	clk := newFakeClock()
	c := newBoundedCache[string, string](8)
	c.now = clk.now
	c.put("err", "x", time.Minute)
	c.put("forever", "y", 0)

	clk.advance(59 * time.Second)
	if _, ok := c.get("err"); !ok {
		t.Fatal("entry expired early")
	}
	clk.advance(time.Second)
	if _, ok := c.get("err"); ok {
		t.Fatal("entry did not expire at its TTL")
	}
	if c.len() != 1 {
		t.Fatalf("expired entry not removed: len = %d", c.len())
	}
	clk.advance(24 * time.Hour)
	if _, ok := c.get("forever"); !ok {
		t.Fatal("ttl 0 entry expired")
	}
}
