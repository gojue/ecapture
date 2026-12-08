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
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// connectionDestroyDelay keeps a destroyed connection resolvable for TLS
	// data records still queued on the independent data perf reader.
	connectionDestroyDelay = 3 * time.Second
	// connectionSweepInterval is the period of the single expiry sweeper.
	connectionSweepInterval = time.Second
	// maxConnectionEntries bounds the cache when destroy records are lost.
	maxConnectionEntries = 65536
	// connectionEvictBatch is how many of the oldest generations are purged
	// when the cache is full, amortizing the generation sort.
	connectionEvictBatch = maxConnectionEntries / 16
)

type connectionKey struct {
	pid uint32
	fd  uint32
}

type connectionInfo struct {
	tuple           string
	sock            uint64
	sourceIP        string
	destinationIP   string
	sourcePort      uint16
	destinationPort uint16
	generation      uint64
	// expireAt is set once the socket is destroyed; zero means live.
	expireAt time.Time
}

// connectionCache joins OpenSSL connection records with TLS data records.
// The two perf maps have independent readers, so all accesses are synchronized.
// Destroyed entries are removed by one lazily started sweeper goroutine; the
// cache is bounded by maxConnectionEntries, evicting the oldest generations.
type connectionCache struct {
	mu             sync.RWMutex
	byPID          map[uint32]map[uint32]connectionInfo
	bySock         map[uint64]connectionKey
	nextGeneration uint64

	// now is the clock; tests may replace it. Nil means time.Now.
	now func() time.Time

	sweeperStop chan struct{}
	sweeperDone chan struct{}
	closed      bool
}

func (c *connectionCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *connectionCache) observe(event *ConnDataEvent) {
	if event.IsDestroy != 0 {
		c.expireLater(event.Sock)
		return
	}
	if event.Fd == 0 || event.Sock == 0 ||
		(event.Family != unix.AF_INET && event.Family != unix.AF_INET6) {
		return
	}

	var source, destination netip.Addr
	if event.Family == unix.AF_INET {
		source = netip.AddrFrom4([4]byte(event.Saddr[:4]))
		destination = netip.AddrFrom4([4]byte(event.Daddr[:4]))
	} else {
		source = netip.AddrFrom16(event.Saddr)
		destination = netip.AddrFrom16(event.Daddr)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.startSweeperLocked()
	if c.byPID == nil {
		c.byPID = make(map[uint32]map[uint32]connectionInfo)
		c.bySock = make(map[uint64]connectionKey)
	}
	if previous, ok := c.byPID[event.Pid][event.Fd]; ok {
		delete(c.bySock, previous.sock)
	}
	if previousKey, ok := c.bySock[event.Sock]; ok {
		c.removeLocked(previousKey, event.Sock)
	}
	if _, replacing := c.byPID[event.Pid][event.Fd]; !replacing && len(c.bySock) >= maxConnectionEntries {
		c.evictOldestLocked(connectionEvictBatch)
	}
	// removeLocked drops the per-PID map when it becomes empty, so create it
	// only after the stale entry is gone. Creating it earlier leads to
	// "assignment to entry in nil map" when the same sock shows up again for
	// the same PID under a different fd.
	if c.byPID[event.Pid] == nil {
		c.byPID[event.Pid] = make(map[uint32]connectionInfo)
	}
	c.nextGeneration++
	c.byPID[event.Pid][event.Fd] = connectionInfo{
		tuple:           event.Tuple,
		sock:            event.Sock,
		sourceIP:        source.String(),
		destinationIP:   destination.String(),
		sourcePort:      event.Sport,
		destinationPort: event.Dport,
		generation:      c.nextGeneration,
	}
	c.bySock[event.Sock] = connectionKey{pid: event.Pid, fd: event.Fd}
}

func (c *connectionCache) lookup(pid, fd uint32) (connectionInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	info, ok := c.byPID[pid][fd]
	return info, ok
}

// len returns the number of live socket entries.
func (c *connectionCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.bySock)
}

// expireLater marks the connection owning sock for removal after
// connectionDestroyDelay. A later reuse of the (pid, fd) slot creates a new
// generation without an expiry, so a stale destroy cannot remove it.
func (c *connectionCache) expireLater(sock uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key, ok := c.bySock[sock]
	if !ok {
		return
	}
	info, ok := c.byPID[key.pid][key.fd]
	if !ok || info.sock != sock {
		return
	}
	if info.expireAt.IsZero() {
		info.expireAt = c.clock().Add(connectionDestroyDelay)
		c.byPID[key.pid][key.fd] = info
	}
}

// expire removes sock immediately if it still belongs to generation.
func (c *connectionCache) expire(sock, generation uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key, ok := c.bySock[sock]
	if !ok {
		return
	}
	if info, ok := c.byPID[key.pid][key.fd]; ok && info.generation == generation {
		c.removeLocked(key, sock)
	}
}

// sweep removes every destroyed entry whose expiry is at or before now.
func (c *connectionCache) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for pid, fds := range c.byPID {
		for fd, info := range fds {
			if !info.expireAt.IsZero() && !info.expireAt.After(now) {
				c.removeLocked(connectionKey{pid: pid, fd: fd}, info.sock)
			}
		}
	}
}

// evictOldestLocked removes up to n entries with the lowest generations.
func (c *connectionCache) evictOldestLocked(n int) {
	if n <= 0 || len(c.bySock) == 0 {
		return
	}
	generations := make([]uint64, 0, len(c.bySock))
	for _, fds := range c.byPID {
		for _, info := range fds {
			generations = append(generations, info.generation)
		}
	}
	slices.Sort(generations)
	if n > len(generations) {
		n = len(generations)
	}
	threshold := generations[n-1]
	for pid, fds := range c.byPID {
		for fd, info := range fds {
			if info.generation <= threshold {
				c.removeLocked(connectionKey{pid: pid, fd: fd}, info.sock)
			}
		}
	}
}

func (c *connectionCache) removeLocked(key connectionKey, sock uint64) {
	delete(c.bySock, sock)
	if c.byPID[key.pid][key.fd].sock != sock {
		return
	}
	delete(c.byPID[key.pid], key.fd)
	if len(c.byPID[key.pid]) == 0 {
		delete(c.byPID, key.pid)
	}
}

// startSweeperLocked starts the single expiry sweeper once. It never restarts
// after Close.
func (c *connectionCache) startSweeperLocked() {
	if c.closed || c.sweeperStop != nil {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	c.sweeperStop, c.sweeperDone = stop, done
	go func() {
		defer close(done)
		ticker := time.NewTicker(connectionSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				c.sweep(c.clock())
			}
		}
	}()
}

// Close stops the sweeper and waits for it. It is idempotent and safe when
// the sweeper was never started.
func (c *connectionCache) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	stop, done := c.sweeperStop, c.sweeperDone
	c.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
}
