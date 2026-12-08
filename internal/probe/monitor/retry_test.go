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
	"testing/synctest"
	"time"
)

// The retry tests run in a synctest bubble: time.AfterFunc uses the bubble's
// fake clock, so the 100 ms / 500 ms / 2 s backoff runs instantly and exactly.
// The probe (and its channels) must be created inside the bubble.

// pendingReq returns the queued discover request, if any, after letting every
// bubble goroutine (timer callbacks included) settle.
func pendingReq(p *Probe) (discoverReq, bool) {
	synctest.Wait()
	select {
	case req := <-p.execCh:
		return req, true
	default:
		return discoverReq{}, false
	}
}

func TestHandleDiscoverRetriesUntilLibraryAppears(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fp := newFakeProc(t)
		root := fp.newRootfs("a")
		fp.writeFile(root, testLibSSL, "ssl")
		// At exec time only the executable is mapped (ld.so has not run).
		fp.addProcess(1, "curl", root, "/usr/bin/curl")
		p, _, att := newDiscoverProbe(t, fp)
		defer close(p.done)

		p.handleDiscover(discoverReq{pid: 1})
		if len(att.targets) != 0 {
			t.Fatal("attached before the library was mapped")
		}
		time.Sleep(retryBackoff[0] - time.Millisecond)
		if req, ok := pendingReq(p); ok {
			t.Fatalf("retry %+v delivered before its backoff", req)
		}
		time.Sleep(time.Millisecond)
		req, ok := pendingReq(p)
		if !ok || req != (discoverReq{pid: 1, attempt: 1}) {
			t.Fatalf("first retry = %+v, %v; want attempt 1", req, ok)
		}

		// Still nothing mapped: a second retry follows after 500 ms.
		p.handleDiscover(req)
		time.Sleep(retryBackoff[1])
		req, ok = pendingReq(p)
		if !ok || req.attempt != 2 {
			t.Fatalf("second retry = %+v, %v; want attempt 2", req, ok)
		}

		// ld.so has now mapped libssl.
		fp.setMaps(1, fp.mapsLine(0, root, "/usr/bin/curl", false)+fp.mapsLine(1, root, testLibSSL, false))
		p.handleDiscover(req)
		if len(att.targets) != 1 || att.targets[0].ID.IsZero() {
			t.Fatalf("targets after retry = %+v, want one", att.targets)
		}
		time.Sleep(10 * time.Second)
		if req, ok := pendingReq(p); ok {
			t.Fatalf("unexpected retry %+v after a successful classification", req)
		}
		if n := p.pendingRetries.Load(); n != 0 {
			t.Fatalf("pendingRetries = %d, want 0", n)
		}
	})
}

func TestHandleDiscoverNoRetryWhenFilteredOrGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fp := newFakeProc(t)
		root := fp.newRootfs("a")
		fp.addProcess(1, "sh", root, "/bin/sh")
		p, _, _ := newDiscoverProbe(t, fp)
		defer close(p.done)

		p.config.SetPid(2) // pid 1 is filtered out
		p.handleDiscover(discoverReq{pid: 1})
		p.config.SetPid(0)
		p.handleDiscover(discoverReq{pid: 999}) // already exited
		time.Sleep(10 * time.Second)
		if req, ok := pendingReq(p); ok {
			t.Fatalf("unexpected retry %+v", req)
		}
		if n := p.pendingRetries.Load(); n != 0 {
			t.Fatalf("pendingRetries = %d, want 0", n)
		}
	})
}

func TestHandleDiscoverStopsAfterMaxAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fp := newFakeProc(t)
		root := fp.newRootfs("a")
		fp.addProcess(1, "sh", root, "/bin/sh") // never maps a TLS library
		p, _, att := newDiscoverProbe(t, fp)
		defer close(p.done)

		start := time.Now()
		req := discoverReq{pid: 1}
		retries := 0
		for {
			p.handleDiscover(req)
			time.Sleep(5 * time.Second)
			next, ok := pendingReq(p)
			if !ok {
				break
			}
			retries++
			if next.attempt != req.attempt+1 {
				t.Fatalf("retry attempt = %d after %d", next.attempt, req.attempt)
			}
			req = next
		}
		if retries != len(retryBackoff) {
			t.Fatalf("retries = %d, want %d", retries, len(retryBackoff))
		}
		if len(att.targets) != 0 {
			t.Fatal("non-TLS process attached")
		}
		if elapsed := time.Since(start); elapsed != time.Duration(len(retryBackoff)+1)*5*time.Second {
			t.Fatalf("fake clock advanced %v", elapsed)
		}
	})
}

func TestScheduleRetryCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fp := newFakeProc(t)
		p := newTestProbe(t, fp)
		defer close(p.done)

		if p.scheduleRetry(discoverReq{pid: 1, attempt: 0}) ||
			p.scheduleRetry(discoverReq{pid: 1, attempt: len(retryBackoff) + 1}) {
			t.Fatal("scheduleRetry accepted an out-of-range attempt")
		}
		p.pendingRetries.Store(maxPendingRetries)
		if p.scheduleRetry(discoverReq{pid: 1, attempt: 1}) {
			t.Fatal("scheduleRetry exceeded maxPendingRetries")
		}
		if n := p.pendingRetries.Load(); n != maxPendingRetries {
			t.Fatalf("pendingRetries = %d after a rejected retry, want %d", n, maxPendingRetries)
		}
		p.pendingRetries.Store(maxPendingRetries - 1)
		if !p.scheduleRetry(discoverReq{pid: 1, attempt: 1}) {
			t.Fatal("scheduleRetry rejected a retry under the cap")
		}
		time.Sleep(retryBackoff[0])
		if req, ok := pendingReq(p); !ok || req.pid != 1 {
			t.Fatalf("retry not delivered: %+v, %v", req, ok)
		}
		if n := p.pendingRetries.Load(); n != maxPendingRetries-1 {
			t.Fatalf("pendingRetries = %d after delivery, want %d", n, maxPendingRetries-1)
		}
	})
}

func TestScheduleRetryReleasedOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fp := newFakeProc(t)
		p := newTestProbe(t, fp)
		// Fill execCh so the timer callback can only leave through done.
		for range cap(p.execCh) {
			p.execCh <- discoverReq{}
		}
		if !p.scheduleRetry(discoverReq{pid: 1, attempt: 1}) {
			t.Fatal("scheduleRetry rejected")
		}
		time.Sleep(retryBackoff[0])
		synctest.Wait()
		if n := p.pendingRetries.Load(); n != 1 {
			t.Fatalf("pendingRetries = %d while blocked, want 1", n)
		}
		close(p.done)
		synctest.Wait()
		if n := p.pendingRetries.Load(); n != 0 {
			t.Fatalf("pendingRetries = %d after close, want 0", n)
		}
	})
}
