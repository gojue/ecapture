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
	"fmt"
	"strings"
	"testing"
)

// stubAttacher replaces attachFn: it records every target and registers it in
// a fake engine (no BPF), so isAttached and purge see real attachments.
type stubAttacher struct {
	p       *Probe
	targets []Target
}

func installStubAttacher(p *Probe) *stubAttacher {
	s := &stubAttacher{p: p}
	p.attachFn = s.attach
	return s
}

func (s *stubAttacher) attach(t Target) error {
	key := engineKey{engine: t.Engine, asset: t.Asset}
	e, ok := s.p.engines[key]
	if !ok {
		e = &loadedEngine{key: key, probe: s.p, attached: map[fileID]*attachment{}}
		s.p.engines[key] = e
	}
	if t.ID.IsZero() {
		return errNoIdentity
	}
	s.targets = append(s.targets, t)
	e.attached[t.ID] = &attachment{path: t.Path}
	return nil
}

// newDiscoverProbe wires a test probe with a stub OpenSSL detector and a stub
// attacher.
func newDiscoverProbe(t *testing.T, fp *fakeProc) (*Probe, *stubDetector, *stubAttacher) {
	t.Helper()
	p := newTestProbe(t, fp)
	det := &stubDetector{d: testOpenSSLDetection(), ok: true}
	p.detectFn = det.fn
	return p, det, installStubAttacher(p)
}

// TestDiscoverTwoContainersSamePathDifferentFiles is the regression test for
// D1: containers A and B ship different libssl.so.3 at the same path, and the
// host has a third, unrelated file there too. Each container must be attached
// through its own root, and a third process sharing A's file (hard link) must
// be deduplicated against A.
func TestDiscoverTwoContainersSamePathDifferentFiles(t *testing.T) {
	fp := newFakeProc(t)
	fp.writeFile(fp.hostRoot, testLibSSL, "host openssl")
	rootA := fp.newRootfs("a")
	libA := fp.writeFile(rootA, testLibSSL, "openssl 3.2 in A")
	rootB := fp.newRootfs("b")
	fp.writeFile(rootB, testLibSSL, "openssl 3.5 in B")
	rootC := fp.newRootfs("c")
	fp.hardLink(libA, rootC, testLibSSL)
	fp.addProcess(1, "curl-a", rootA, "/usr/bin/curl", testLibSSL)
	fp.addProcess(2, "curl-b", rootB, "/usr/bin/curl", testLibSSL)
	fp.addProcess(3, "curl-c", rootC, "/usr/bin/curl", testLibSSL)

	p, det, att := newDiscoverProbe(t, fp)
	for pid := 1; pid <= 3; pid++ {
		if res := p.discover(pid); !res.resolved || res.filtered || res.classified != 1 {
			t.Fatalf("pid %d: discover = %+v", pid, res)
		}
	}

	if len(att.targets) != 2 {
		t.Fatalf("attach calls = %d (%+v), want 2 for 3 processes", len(att.targets), att.targets)
	}
	if len(det.calls) != 2 {
		t.Fatalf("detector calls = %d, want 2 (one per distinct file)", len(det.calls))
	}
	if att.targets[0].ID == att.targets[1].ID {
		t.Fatalf("both targets share identity %v", att.targets[0].ID)
	}
	for i, tg := range att.targets {
		want := fmt.Sprintf("%s/%d/root%s", fp.procRoot, i+1, testLibSSL)
		if tg.Path != want {
			t.Errorf("target %d path = %q, want %q", i, tg.Path, want)
		}
		if strings.HasPrefix(tg.Path, fp.hostRoot) {
			t.Errorf("target %d attached through the host path %q", i, tg.Path)
		}
	}
	for _, path := range det.calls {
		if strings.HasPrefix(path, fp.hostRoot) {
			t.Errorf("detector inspected the unrelated host file %q", path)
		}
	}
}

func TestDiscoverUsesHostPathForSharedFile(t *testing.T) {
	fp := newFakeProc(t)
	hostLib := fp.writeFile(fp.hostRoot, testLibSSL, "host openssl")
	root := fp.newRootfs("a")
	fp.hardLink(hostLib, root, testLibSSL)
	fp.addProcess(1, "curl", root, "/usr/bin/curl", testLibSSL)

	p, _, att := newDiscoverProbe(t, fp)
	p.discover(1)
	if len(att.targets) != 1 || att.targets[0].Path != hostLib {
		t.Fatalf("targets = %+v, want one attached through host path %q", att.targets, hostLib)
	}
}

func TestDiscoverSkipsDeletedMapping(t *testing.T) {
	fp := newFakeProc(t)
	root := fp.newRootfs("a")
	fp.writeFile(root, testLibSSL, "new openssl")
	fp.addProcess(1, "curl", root, "/usr/bin/curl")
	fp.setMaps(1, "7f0000000000-7f0000001000 r-xp 00000000 08:01 4242 /usr/lib/libssl.so.3 (deleted)\n")

	p, det, att := newDiscoverProbe(t, fp)
	res := p.discover(1)
	if res.classified != 1 {
		t.Fatalf("discover = %+v, want openssl classified", res)
	}
	if len(att.targets) != 0 || len(det.calls) != 0 {
		t.Fatalf("deleted mapping: attach %d, detect %d; want neither", len(att.targets), len(det.calls))
	}
	if p.detectCache.len() != 0 {
		t.Fatalf("stale mapping cached (%d entries)", p.detectCache.len())
	}
}

func TestDiscoverFilteredByPid(t *testing.T) {
	fp := newFakeProc(t)
	root := fp.newRootfs("a")
	fp.writeFile(root, testLibSSL, "ssl")
	fp.addProcess(1, "curl", root, "/usr/bin/curl", testLibSSL)
	p, _, att := newDiscoverProbe(t, fp)
	p.config.SetPid(2)
	if res := p.discover(1); !res.filtered {
		t.Fatalf("discover = %+v, want filtered", res)
	}
	if len(att.targets) != 0 {
		t.Fatal("filtered process attached")
	}
}

func TestRescanPurgesStaleAttachmentsAndCache(t *testing.T) {
	fp := newFakeProc(t)
	rootA := fp.newRootfs("a")
	fp.writeFile(rootA, testLibSSL, "a")
	rootB := fp.newRootfs("b")
	fp.writeFile(rootB, testLibSSL, "b")
	fp.addProcess(1, "curl-a", rootA, "/usr/bin/curl", testLibSSL)
	fp.addProcess(2, "curl-b", rootB, "/usr/bin/curl", testLibSSL)

	p, _, att := newDiscoverProbe(t, fp)
	p.config.RescanIntervalSec = 5
	p.rescan(true)
	if len(att.targets) != 2 {
		t.Fatalf("initial scan attached %d, want 2", len(att.targets))
	}
	idA, idB := att.targets[0].ID, att.targets[1].ID
	key := engineKey{engine: string(StackOpenSSL), asset: testOpenSSLDetection().Asset}
	e := p.engines[key]

	fp.removeProcess(1)
	// The initial scan never purges, whatever the interval.
	p.rescan(true)
	if !e.isAttached(idA) {
		t.Fatal("initial scan purged an attachment")
	}
	p.rescan(false) // first miss
	if !e.isAttached(idA) {
		t.Fatal("purged before the grace period")
	}
	p.rescan(false) // second miss: purge
	if e.isAttached(idA) {
		t.Fatal("stale attachment not purged after the grace period")
	}
	if !e.isAttached(idB) {
		t.Fatal("live attachment purged")
	}
	if _, ok := p.detectCache.get(detectKey(StackOpenSSL, idA)); ok {
		t.Fatal("detection of the purged file still cached")
	}
	if _, ok := p.detectCache.get(detectKey(StackOpenSSL, idB)); !ok {
		t.Fatal("detection of the live file dropped")
	}
}

func TestRescanWithoutIntervalNeverPurges(t *testing.T) {
	fp := newFakeProc(t)
	root := fp.newRootfs("a")
	fp.writeFile(root, testLibSSL, "a")
	fp.addProcess(1, "curl", root, "/usr/bin/curl", testLibSSL)
	p, _, att := newDiscoverProbe(t, fp)
	p.rescan(true)
	fp.removeProcess(1)
	for range 3 {
		p.rescan(false)
	}
	e := p.engines[engineKey{engine: string(StackOpenSSL), asset: testOpenSSLDetection().Asset}]
	if !e.isAttached(att.targets[0].ID) {
		t.Fatal("purged without --rescan-interval")
	}
}
