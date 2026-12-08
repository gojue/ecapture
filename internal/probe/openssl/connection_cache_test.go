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
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func connEvent(pid, fd uint32, sock uint64) *ConnDataEvent {
	return &ConnDataEvent{connDataEvent: connDataEvent{
		Pid: pid, Fd: fd, Sock: sock, Family: unix.AF_INET,
	}}
}

func TestConnectionCacheExpiresDestroyedEntries(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	cache := &connectionCache{now: clock.Now}
	defer cache.Close()

	cache.observe(connEvent(1, 3, 10))
	cache.observe(connEvent(1, 4, 11))
	cache.observe(&ConnDataEvent{connDataEvent: connDataEvent{Sock: 10, IsDestroy: 1}})

	clock.Advance(connectionDestroyDelay - time.Millisecond)
	cache.sweep(clock.Now())
	if _, ok := cache.lookup(1, 3); !ok {
		t.Fatal("destroyed entry removed before connectionDestroyDelay elapsed")
	}

	clock.Advance(time.Millisecond)
	cache.sweep(clock.Now())
	if _, ok := cache.lookup(1, 3); ok {
		t.Fatal("destroyed entry not removed after connectionDestroyDelay")
	}
	if _, ok := cache.lookup(1, 4); !ok {
		t.Fatal("live entry removed by sweep")
	}
	if got := cache.len(); got != 1 {
		t.Fatalf("cache len = %d, want 1", got)
	}
}

func TestConnectionCacheReuseCancelsPendingExpiry(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	cache := &connectionCache{now: clock.Now}
	defer cache.Close()

	cache.observe(connEvent(1, 3, 10))
	cache.observe(&ConnDataEvent{connDataEvent: connDataEvent{Sock: 10, IsDestroy: 1}})
	cache.observe(connEvent(1, 3, 10)) // fd and sock reused before the sweep
	clock.Advance(2 * connectionDestroyDelay)
	cache.sweep(clock.Now())
	if _, ok := cache.lookup(1, 3); !ok {
		t.Fatal("stale destroy removed the reused connection")
	}
}

func TestConnectionCacheBoundedEvictsOldestGenerations(t *testing.T) {
	cache := &connectionCache{}
	defer cache.Close()

	for i := 0; i < maxConnectionEntries; i++ {
		cache.observe(connEvent(uint32(i/1000+1), uint32(i%1000+1), uint64(i+1)))
	}
	if got := cache.len(); got != maxConnectionEntries {
		t.Fatalf("cache len = %d, want %d", got, maxConnectionEntries)
	}

	cache.observe(connEvent(9999, 1, uint64(maxConnectionEntries+1)))
	want := maxConnectionEntries - connectionEvictBatch + 1
	if got := cache.len(); got != want {
		t.Fatalf("cache len after overflow = %d, want %d", got, want)
	}
	if _, ok := cache.lookup(1, 1); ok {
		t.Fatal("oldest generation was not evicted")
	}
	if _, ok := cache.lookup(9999, 1); !ok {
		t.Fatal("newest entry missing after eviction")
	}
	last := maxConnectionEntries - 1
	if _, ok := cache.lookup(uint32(last/1000+1), uint32(last%1000+1)); !ok {
		t.Fatal("recent entry evicted instead of the oldest")
	}
}

func TestConnectionCacheSweeperLifecycle(t *testing.T) {
	var neverStarted connectionCache
	neverStarted.Close()
	neverStarted.Close()

	cache := &connectionCache{}
	cache.observe(connEvent(1, 3, 10))
	cache.mu.RLock()
	done := cache.sweeperDone
	cache.mu.RUnlock()
	if done == nil {
		t.Fatal("sweeper not started by observe")
	}
	cache.Close()
	select {
	case <-done:
	default:
		t.Fatal("Close returned before the sweeper exited")
	}
	cache.Close()

	// observe after Close must not restart the sweeper.
	cache.observe(connEvent(1, 4, 11))
	cache.mu.RLock()
	restarted := cache.sweeperDone != done
	cache.mu.RUnlock()
	if restarted {
		t.Fatal("sweeper restarted after Close")
	}
}

// A sock that is seen again for the same PID under another fd used to remove
// the PID's only entry (and with it the per-PID map) right before the new
// entry was stored, which panicked with "assignment to entry in nil map".
func TestConnectionCacheObserveSameSockNewFD(t *testing.T) {
	var cache connectionCache
	defer cache.Close()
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

// Overflow eviction can drop the per-PID map of the PID being inserted; the
// map must be recreated after eviction instead of written while nil.
func TestConnectionCacheEvictionRecreatesPIDMap(t *testing.T) {
	cache := &connectionCache{}
	defer cache.Close()

	for i := 0; i < maxConnectionEntries; i++ {
		cache.observe(connEvent(uint32(i/1000+1), uint32(i%1000+1), uint64(i+1)))
	}
	// PID 1 owns only the oldest generations, so eviction removes its map.
	cache.observe(connEvent(1, 2000, uint64(maxConnectionEntries+1)))
	if _, ok := cache.lookup(1, 1); ok {
		t.Fatal("oldest PID 1 entry survived eviction")
	}
	if _, ok := cache.lookup(1, 2000); !ok {
		t.Fatal("entry inserted after eviction is missing")
	}
	// A destroy for an evicted sock is ignored.
	cache.observe(&ConnDataEvent{connDataEvent: connDataEvent{Sock: 1, IsDestroy: 1}})
	if got, want := cache.len(), maxConnectionEntries-connectionEvictBatch+1; got != want {
		t.Fatalf("cache len = %d, want %d", got, want)
	}
}

// Replacing an existing (pid, fd) slot at the cap must not evict anything.
func TestConnectionCacheReplaceAtCapDoesNotEvict(t *testing.T) {
	cache := &connectionCache{}
	defer cache.Close()

	for i := 0; i < maxConnectionEntries; i++ {
		cache.observe(connEvent(uint32(i/1000+1), uint32(i%1000+1), uint64(i+1)))
	}
	cache.observe(connEvent(1, 1, uint64(maxConnectionEntries+1)))
	if got := cache.len(); got != maxConnectionEntries {
		t.Fatalf("cache len = %d, want %d", got, maxConnectionEntries)
	}
	info, ok := cache.lookup(1, 1)
	if !ok || info.sock != uint64(maxConnectionEntries+1) {
		t.Fatalf("replaced entry = %+v ok=%t", info, ok)
	}
}

// The perf readers for connect_events and tls_events run concurrently with the
// sweeper; run them together under -race.
func TestConnectionCacheConcurrentAccess(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	cache := &connectionCache{now: clock.Now}
	defer cache.Close()

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				sock := uint64(w*10000 + i + 1)
				cache.observe(connEvent(uint32(w+1), uint32(i%64+1), sock))
				cache.lookup(uint32(w+1), uint32(i%64+1))
				cache.observe(&ConnDataEvent{connDataEvent: connDataEvent{Sock: sock, IsDestroy: 1}})
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			clock.Advance(time.Second)
			cache.sweep(clock.Now())
		}
	}()
	wg.Wait()

	clock.Advance(2 * connectionDestroyDelay)
	cache.sweep(clock.Now())
	if got := cache.len(); got != 0 {
		t.Fatalf("cache len after final sweep = %d, want 0", got)
	}
}
