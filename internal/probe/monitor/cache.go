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
	"sync"
	"time"
)

const (
	// detectCacheMax and classifyCacheMax bound the per-identity caches. A
	// host with more distinct TLS files or executables than this just pays a
	// re-detection after the cache is cleared.
	detectCacheMax   = 4096
	classifyCacheMax = 4096

	// detectErrorTTL retries a failing detection (e.g. a truncated ELF still
	// being written) after a minute.
	detectErrorTTL = 60 * time.Second
	// detectNegativeTTL re-checks files that resolved no hooks.
	detectNegativeTTL = 10 * time.Minute
	// classifyTTL re-inspects executables periodically.
	classifyTTL = 10 * time.Minute
)

// cacheEntry is one boundedCache value with its optional expiry.
type cacheEntry[V any] struct {
	v       V
	expires time.Time // zero: never expires
}

// boundedCache is a small mutex-guarded map with per-entry TTL and a hard size
// cap. When an insert would exceed limit, the whole map is cleared: entries are
// cheap to recompute, and this keeps memory bounded without LRU bookkeeping.
type boundedCache[K comparable, V any] struct {
	mu    sync.Mutex
	limit int
	now   func() time.Time
	m     map[K]cacheEntry[V]
}

func newBoundedCache[K comparable, V any](limit int) *boundedCache[K, V] {
	return &boundedCache[K, V]{limit: limit, now: time.Now, m: make(map[K]cacheEntry[V])}
}

// get returns the live value for k, dropping it if it has expired.
func (c *boundedCache[K, V]) get(k K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok {
		var zero V
		return zero, false
	}
	if !e.expires.IsZero() && !c.now().Before(e.expires) {
		delete(c.m, k)
		var zero V
		return zero, false
	}
	return e.v, true
}

// put stores v under k; ttl <= 0 means the entry never expires.
func (c *boundedCache[K, V]) put(k K, v V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[k]; !ok && len(c.m) >= c.limit {
		clear(c.m)
	}
	e := cacheEntry[V]{v: v}
	if ttl > 0 {
		e.expires = c.now().Add(ttl)
	}
	c.m[k] = e
}

func (c *boundedCache[K, V]) delete(k K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, k)
}

func (c *boundedCache[K, V]) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}
