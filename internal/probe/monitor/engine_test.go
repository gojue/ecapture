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
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
)

// These tests exercise the loadedEngine registry and attach dedup logic without
// loading any eBPF object or attaching a real uprobe. They are hermetic: no
// root privileges, no kernel features, and no running probe are required.

func TestEngineKeyEqualityAndMapKeying(t *testing.T) {
	a := engineKey{engine: string(StackOpenSSL), asset: "openssl_3_5_0_kern.o"}
	b := engineKey{engine: string(StackOpenSSL), asset: "openssl_3_5_0_kern.o"}
	c := engineKey{engine: string(StackOpenSSL), asset: "openssl_1_1_1_kern.o"}
	d := engineKey{engine: string(StackGo), asset: "openssl_3_5_0_kern.o"}

	if a != b {
		t.Fatalf("identical engineKey values are not equal: %+v vs %+v", a, b)
	}
	if a == c {
		t.Fatalf("engineKey differing only by asset compares equal: %+v", a)
	}
	if a == d {
		t.Fatalf("engineKey differing only by engine compares equal: %+v", a)
	}

	reg := map[engineKey]*loadedEngine{a: {key: a}}
	if got := reg[b]; got == nil {
		t.Fatal("lookup with an equal engineKey returned nil")
	}
	if _, ok := reg[c]; ok {
		t.Fatal("lookup with a different asset unexpectedly matched")
	}
	if _, ok := reg[d]; ok {
		t.Fatal("lookup with a different engine unexpectedly matched")
	}
}

func TestLoadedEngineAttachDedup(t *testing.T) {
	e := &loadedEngine{attached: map[fileID]*attachment{}}
	id := fileID{Dev: 1, Ino: 4242}
	e.attached[id] = &attachment{path: "/usr/lib/libssl.so.3", missed: 1}

	// The path does not exist. If dedup were bypassed, attach would call
	// link.OpenExecutable and fail; a nil error proves the identity short-circuit.
	err := e.attach(Target{
		Engine: string(StackOpenSSL),
		Asset:  "openssl_3_5_0_kern.o",
		Path:   "/nonexistent/ecapture-monitor/definitely-missing.so",
		ID:     id,
		Hooks:  []HookSpec{{FuncName: "probe_ssl_master_key", Symbol: "SSL_write_key"}},
	})
	if err != nil {
		t.Fatalf("attach() for an already-attached identity returned error: %v", err)
	}
	a := e.attached[id]
	if a == nil || len(a.links) != 0 {
		t.Fatalf("attached[%v] = %+v, want the original attachment without links", id, a)
	}
	if a.missed != 0 {
		t.Fatalf("missed = %d, want 0 after a dedup hit", a.missed)
	}
}

func TestLoadedEngineAttachOpensExecutableWhenNew(t *testing.T) {
	e := &loadedEngine{attached: map[fileID]*attachment{}}

	// Control for the dedup test: an unmarked identity must reach
	// link.OpenExecutable, which fails for a missing path.
	id := fileID{Dev: 1, Ino: 7}
	err := e.attach(Target{
		Engine: string(StackOpenSSL),
		Asset:  "openssl_3_5_0_kern.o",
		Path:   "/nonexistent/ecapture-monitor/definitely-missing.so",
		ID:     id,
	})
	if err == nil {
		t.Fatal("attach() with an unmarked identity and missing executable = nil, want error")
	}
	if e.isAttached(id) {
		t.Fatal("isAttached = true, want false after a failed attach")
	}
}

func TestProbeEnsureEngineReturnsCachedInstance(t *testing.T) {
	p, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() error = %v", err)
	}

	key := engineKey{engine: string(StackOpenSSL), asset: "openssl_3_5_0_kern.o"}
	existing := &loadedEngine{key: key, attached: map[fileID]*attachment{}}
	p.engines[key] = existing

	// ensureEngine must return the cached engine for the same engine+asset key
	// without calling load(), so this stays hermetic.
	got, err := p.ensureEngine(Target{Engine: string(StackOpenSSL), Asset: "openssl_3_5_0_kern.o"})
	if err != nil {
		t.Fatalf("ensureEngine() error = %v", err)
	}
	if got != existing {
		t.Fatalf("ensureEngine() returned %p, want cached instance %p", got, existing)
	}
}

func TestLoadedEngineAttachRejectsZeroIdentity(t *testing.T) {
	e := &loadedEngine{attached: map[fileID]*attachment{}}
	err := e.attach(Target{Engine: string(StackOpenSSL), Path: "/nonexistent/libssl.so.3"})
	if !errors.Is(err, errNoIdentity) {
		t.Fatalf("attach() with zero identity = %v, want errNoIdentity", err)
	}
	if len(e.attached) != 0 {
		t.Fatalf("attached = %v, want empty", e.attached)
	}
}

func TestLoadedEngineAttachWithoutProgramsDoesNotMark(t *testing.T) {
	// A real file so link.OpenExecutable succeeds (it only stats the path);
	// no programs are loaded, so every hook is skipped.
	path := filepath.Join(t.TempDir(), "libssl.so.3")
	if err := os.WriteFile(path, []byte("not really an ELF"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &loadedEngine{programs: map[string]*ebpf.Program{}, attached: map[fileID]*attachment{}}
	id := fileID{Dev: 1, Ino: 99}
	err := e.attach(Target{
		Engine: string(StackOpenSSL),
		Path:   path,
		ID:     id,
		Hooks:  []HookSpec{{FuncName: "probe_ssl_master_key", Symbol: "SSL_write_key"}},
	})
	if !errors.Is(err, errNoHooksAttached) {
		t.Fatalf("attach() without programs = %v, want errNoHooksAttached", err)
	}
	if e.isAttached(id) {
		t.Fatal("target marked attached although no hook was attached")
	}
}

// countingCloser records Close calls.
type countingCloser struct{ n *int }

func (c countingCloser) Close() error { *c.n++; return nil }

func TestLoadedEnginePurgeHonorsGrace(t *testing.T) {
	closed := 0
	live := fileID{Dev: 1, Ino: 1}
	gone := fileID{Dev: 1, Ino: 2}
	e := &loadedEngine{
		key: engineKey{engine: string(StackOpenSSL)},
		attached: map[fileID]*attachment{
			live: {path: "/live", links: []io.Closer{countingCloser{&closed}}},
			gone: {path: "/gone", links: []io.Closer{countingCloser{&closed}, countingCloser{&closed}}},
		},
	}
	alive := map[fileID]struct{}{live: {}}

	if got := e.purge(alive, 2); len(got) != 0 || closed != 0 {
		t.Fatalf("first miss purged %v (closed %d), want nothing", got, closed)
	}
	// Seen again: the counter resets, so the next miss is the first again.
	if got := e.purge(map[fileID]struct{}{live: {}, gone: {}}, 2); len(got) != 0 {
		t.Fatalf("purge with gone alive = %v", got)
	}
	if got := e.purge(alive, 2); len(got) != 0 {
		t.Fatalf("miss after reset purged %v", got)
	}
	got := e.purge(alive, 2)
	if len(got) != 1 || got[0] != gone {
		t.Fatalf("second consecutive miss purged %v, want [%v]", got, gone)
	}
	if closed != 2 {
		t.Fatalf("closed = %d, want both links of the purged target", closed)
	}
	if e.isAttached(gone) || !e.isAttached(live) {
		t.Fatal("wrong attachments left after purge")
	}

	e.close()
	if closed != 3 || len(e.attached) != 0 {
		t.Fatalf("close: closed = %d, attached = %d", closed, len(e.attached))
	}
}
