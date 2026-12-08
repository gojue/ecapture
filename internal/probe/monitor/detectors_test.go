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
	"slices"
	"testing"
	"time"

	"github.com/gojue/ecapture/v2/internal/probe/openssl"
)

const testLibSSL = "/usr/lib/libssl.so.3"

// stubDetector counts detector invocations and returns a fixed result.
type stubDetector struct {
	calls []string
	d     *detection
	ok    bool
	err   error
}

func (s *stubDetector) fn(Stack) detectFunc {
	return func(path string) (*detection, bool, error) {
		s.calls = append(s.calls, path)
		return s.d, s.ok, s.err
	}
}

func testOpenSSLDetection() *detection {
	return &detection{
		Engine:  string(StackOpenSSL),
		Asset:   "openssl_3_0_0_kern.o",
		Version: "openssl 3.0.0",
		Hooks:   []HookSpec{{FuncName: "probe_ssl_master_key", Symbol: "SSL_write_key"}},
	}
}

func TestDetectKeyIgnoresPathAndPid(t *testing.T) {
	id := fileID{Dev: 41, Ino: 1234}
	a := detectKey(StackOpenSSL, id)
	if a != detectKey(StackOpenSSL, fileID{Dev: 41, Ino: 1234}) {
		t.Fatal("same identity produced different keys")
	}
	if a == detectKey(StackOpenSSL, fileID{Dev: 42, Ino: 1234}) {
		t.Fatal("different dev produced the same key")
	}
	if a == detectKey(StackOpenSSL, fileID{Dev: 41, Ino: 1235}) {
		t.Fatal("different inode produced the same key")
	}
	if a == detectKey(StackGo, id) {
		t.Fatal("different stack produced the same key")
	}

	// Two processes mapping the same file through different paths share one
	// key; the same path in another container with a different file does not.
	fp := newFakeProc(t)
	rootA := fp.newRootfs("a")
	libA := fp.writeFile(rootA, testLibSSL, "a")
	rootB := fp.newRootfs("b")
	fp.hardLink(libA, rootB, "/opt/other/libssl.so.3")
	rootC := fp.newRootfs("c")
	fp.writeFile(rootC, testLibSSL, "c")
	fp.addProcess(1, "a", rootA, "/bin/a", testLibSSL)
	fp.addProcess(2, "b", rootB, "/bin/b", "/opt/other/libssl.so.3")
	fp.addProcess(3, "c", rootC, "/bin/c", testLibSSL)
	key := func(pid int) string {
		pi, err := fp.fs().resolveProc(pid)
		if err != nil {
			t.Fatal(err)
		}
		src, ok := sourceFor(StackOpenSSL, pi)
		if !ok {
			t.Fatalf("pid %d: no openssl source", pid)
		}
		return detectKey(StackOpenSSL, src.id)
	}
	if key(1) != key(2) {
		t.Fatal("same file via different paths/pids produced different keys")
	}
	if key(1) == key(3) {
		t.Fatal("different files at the same path produced the same key")
	}
}

func TestDetectCachesPositiveNegativeError(t *testing.T) {
	fp := newFakeProc(t)
	root := fp.newRootfs("a")
	fp.writeFile(root, testLibSSL, "ssl")
	fp.addProcess(1, "a", root, "/bin/a", testLibSSL)
	fp.addProcess(2, "b", root, "/bin/b", testLibSSL)

	run := func(t *testing.T, stub *stubDetector, ttl time.Duration) {
		t.Helper()
		p := newTestProbe(t, fp)
		clk := newFakeClock()
		p.detectCache.now = clk.now
		p.detectFn = stub.fn
		detectPid := func(pid int) (*detection, string, error) {
			pi, err := p.fs.resolveProc(pid)
			if err != nil {
				t.Fatal(err)
			}
			src, _ := sourceFor(StackOpenSSL, pi)
			return p.detect(StackOpenSSL, src, pi)
		}
		d1, path1, err1 := detectPid(1)
		d2, path2, err2 := detectPid(2)
		if len(stub.calls) != 1 {
			t.Fatalf("detector calls = %d, want 1 for two pids mapping one file", len(stub.calls))
		}
		if (err1 == nil) != (err2 == nil) || (d1 == nil) != (d2 == nil) {
			t.Fatalf("cached result differs: (%v,%v) vs (%v,%v)", d1, err1, d2, err2)
		}
		if d1 != nil && (path1 == "" || path2 != "") {
			t.Fatalf("paths = %q, %q; want fresh path then \"\" on hit", path1, path2)
		}
		if ttl == 0 {
			clk.advance(24 * time.Hour)
			_, _, _ = detectPid(1)
			if len(stub.calls) != 1 {
				t.Fatalf("positive entry expired: calls = %d", len(stub.calls))
			}
			return
		}
		clk.advance(ttl - time.Second)
		_, _, _ = detectPid(1)
		if len(stub.calls) != 1 {
			t.Fatalf("entry expired early: calls = %d", len(stub.calls))
		}
		clk.advance(time.Second)
		_, _, _ = detectPid(2)
		if len(stub.calls) != 2 {
			t.Fatalf("entry did not expire after %v: calls = %d", ttl, len(stub.calls))
		}
	}

	t.Run("positive", func(t *testing.T) {
		run(t, &stubDetector{d: testOpenSSLDetection(), ok: true}, 0)
	})
	t.Run("negative", func(t *testing.T) {
		run(t, &stubDetector{}, detectNegativeTTL)
	})
	t.Run("error", func(t *testing.T) {
		run(t, &stubDetector{err: errors.New("truncated ELF")}, detectErrorTTL)
	})
}

func TestDetectZeroIdentityNotCached(t *testing.T) {
	fp := newFakeProc(t)
	p := newTestProbe(t, fp)
	stub := &stubDetector{d: testOpenSSLDetection(), ok: true}
	p.detectFn = stub.fn
	d, _, err := p.detect(StackOpenSSL, stackSource{path: testLibSSL}, ProcInfo{Pid: 1})
	if d != nil || err != nil || len(stub.calls) != 0 || p.detectCache.len() != 0 {
		t.Fatalf("zero identity: d=%v err=%v calls=%d cache=%d", d, err, len(stub.calls), p.detectCache.len())
	}
}

func TestSourceFor(t *testing.T) {
	nss := MapEntry{Path: "/usr/lib64/libssl3.so", ID: fileID{Dev: 1, Ino: 11}}
	ssl := MapEntry{Path: "/usr/lib/libssl.so.3", ID: fileID{Dev: 1, Ino: 10}, Deleted: true}
	pi := ProcInfo{
		Exe:        "/usr/bin/app",
		ExeID:      fileID{Dev: 2, Ino: 20},
		ExeDeleted: true,
		Maps:       []MapEntry{nss, ssl},
	}
	tests := []struct {
		stack Stack
		want  stackSource
		ok    bool
	}{
		// libssl3.so (NSS) must not be picked as the OpenSSL source.
		{StackOpenSSL, stackSource{path: ssl.Path, id: ssl.ID, deleted: true}, true},
		{StackGo, stackSource{path: pi.Exe, id: pi.ExeID, deleted: true}, true},
		{Stack("unknown"), stackSource{}, false},
	}
	for _, tt := range tests {
		got, ok := sourceFor(tt.stack, pi)
		if got != tt.want || ok != tt.ok {
			t.Errorf("sourceFor(%s) = %+v, %v; want %+v, %v", tt.stack, got, ok, tt.want, tt.ok)
		}
	}
	if _, ok := sourceFor(StackOpenSSL, ProcInfo{}); ok {
		t.Error("sourceFor(openssl) without libssl mapped = ok")
	}
	if _, ok := sourceFor(StackGo, ProcInfo{}); ok {
		t.Error("sourceFor(go) without exe = ok")
	}
}

func TestClassifyCacheKeyedByExeIdentity(t *testing.T) {
	fp := newFakeProc(t)
	rootA := fp.newRootfs("a")
	exeA := fp.writeFile(rootA, "/usr/bin/app", "go binary")
	rootB := fp.newRootfs("b")
	fp.hardLink(exeA, rootB, "/opt/app") // same file, other path
	rootC := fp.newRootfs("c")
	fp.writeFile(rootC, "/usr/bin/app", "c binary") // same path, other file
	fp.addProcess(1, "a", rootA, "/usr/bin/app")
	fp.addProcess(2, "b", rootB, "/opt/app")
	fp.addProcess(3, "c", rootC, "/usr/bin/app")

	p := newTestProbe(t, fp)
	var inspected []string
	p.classifyExeFn = func(resolved string) Stack {
		inspected = append(inspected, resolved)
		if resolved == p.fs.path(3, "root")+"/usr/bin/app" {
			return ""
		}
		return StackGo
	}
	classifyPid := func(pid int) []Stack {
		pi, err := p.fs.resolveProc(pid)
		if err != nil {
			t.Fatal(err)
		}
		return p.classify(pi)
	}
	if got := classifyPid(1); !slices.Equal(got, []Stack{StackGo}) {
		t.Fatalf("pid 1 = %v", got)
	}
	if got := classifyPid(2); !slices.Equal(got, []Stack{StackGo}) {
		t.Fatalf("pid 2 = %v", got)
	}
	if len(inspected) != 1 {
		t.Fatalf("ELF inspections = %d, want 1 for one file reached via two paths", len(inspected))
	}
	if got := classifyPid(3); len(got) != 0 {
		t.Fatalf("pid 3 (other file at same path) = %v, want none", got)
	}
	if len(inspected) != 2 {
		t.Fatalf("ELF inspections = %d, want 2", len(inspected))
	}
}

// TestOpenSSLHooksMirrorKeylogMode checks the three hook layouts of the tls
// module's keylog mode: BoringSSL ssl_log_secret, the BoringSSL
// SSL_do_handshake fallback and the OpenSSL master-key probe.
func TestOpenSSLHooksMirrorKeylogMode(t *testing.T) {
	tests := []struct {
		name string
		info openssl.KeylogLibrary
		want []HookSpec
	}{
		{
			name: "boringssl ssl_log_secret",
			info: openssl.KeylogLibrary{IsBoringSSL: true, BoringSSLKeylogAddr: 0x1234, Hooks: []string{"SSL_do_handshake"}},
			want: []HookSpec{{Section: "uprobe/bssl_keylog", FuncName: "uprobe_bssl_keylog", Address: 0x1234}},
		},
		{
			name: "boringssl handshake fallback",
			info: openssl.KeylogLibrary{IsBoringSSL: true, Hooks: []string{"SSL_do_handshake"}},
			want: []HookSpec{
				{Section: "uprobe/bssl_do_handshake", FuncName: "uprobe_bssl_do_handshake", Symbol: "SSL_do_handshake"},
				{Section: "uretprobe/bssl_do_handshake", FuncName: "uretprobe_bssl_do_handshake", Symbol: "SSL_do_handshake", Ret: true},
			},
		},
		{
			name: "openssl",
			info: openssl.KeylogLibrary{Hooks: []string{"SSL_write", "SSL_do_handshake"}},
			want: []HookSpec{
				{Section: "uprobe/SSL_write_key", FuncName: "probe_ssl_master_key", Symbol: "SSL_write"},
				{Section: "uprobe/SSL_write_key", FuncName: "probe_ssl_master_key", Symbol: "SSL_do_handshake"},
			},
		},
		{name: "no hooks", info: openssl.KeylogLibrary{}, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := opensslHooks(&tt.info); !slices.Equal(got, tt.want) {
				t.Fatalf("opensslHooks() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
