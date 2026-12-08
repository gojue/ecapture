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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeProc is a hermetic /proc fixture rooted in t.TempDir(). It needs no root
// and no BPF: each fake process is a directory with comm, cgroup, ns/*, exe,
// root and maps entries shaped like the kernel's.
type fakeProc struct {
	t        *testing.T
	base     string
	procRoot string
	hostRoot string
}

func newFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	base := t.TempDir()
	fp := &fakeProc{
		t:        t,
		base:     base,
		procRoot: filepath.Join(base, "proc"),
		hostRoot: filepath.Join(base, "host"),
	}
	for _, d := range []string{fp.procRoot, fp.hostRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return fp
}

// fs returns a procFS pointed at the fixture.
func (fp *fakeProc) fs() procFS {
	return procFS{procRoot: fp.procRoot, hostRoot: fp.hostRoot}
}

// newRootfs creates an empty container root filesystem directory.
func (fp *fakeProc) newRootfs(name string) string {
	fp.t.Helper()
	root := filepath.Join(fp.base, "rootfs", name)
	if err := os.MkdirAll(root, 0o755); err != nil {
		fp.t.Fatal(err)
	}
	return root
}

// writeFile creates root+rel with content and returns its full path.
func (fp *fakeProc) writeFile(root, rel, content string) string {
	fp.t.Helper()
	full := root + rel
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		fp.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		fp.t.Fatal(err)
	}
	return full
}

// hardLink makes root+rel the same file (same identity) as src.
func (fp *fakeProc) hardLink(src, root, rel string) string {
	fp.t.Helper()
	full := root + rel
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		fp.t.Fatal(err)
	}
	if err := os.Link(src, full); err != nil {
		fp.t.Fatal(err)
	}
	return full
}

// mapsLine renders one /proc/<pid>/maps line for rootfs+p, taking dev/inode
// from stat() the way the kernel reports the mapped inode.
func (fp *fakeProc) mapsLine(i int, rootfs, p string, deleted bool) string {
	fp.t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(rootfs+p, &st); err != nil {
		fp.t.Fatalf("stat %s: %v", rootfs+p, err)
	}
	dev := uint64(st.Dev) //nolint:unconvert // Dev width differs per arch.
	suffix := ""
	if deleted {
		suffix = " (deleted)"
	}
	start := uint64(0x7f0000000000) + uint64(i)*0x100000
	return fmt.Sprintf("%x-%x r-xp 00000000 %02x:%02x %d %s%s\n",
		start, start+0x1000, unix.Major(dev), unix.Minor(dev), st.Ino, p, suffix)
}

// addProcess creates procRoot/<pid> for a process whose root is rootfs, whose
// executable is exe and which maps libs (all paths inside rootfs).
func (fp *fakeProc) addProcess(pid int, comm, rootfs, exe string, libs ...string) {
	fp.t.Helper()
	dir := filepath.Join(fp.procRoot, fmt.Sprint(pid))
	if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
		fp.t.Fatal(err)
	}
	mustWrite := func(rel, content string) {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
			fp.t.Fatal(err)
		}
	}
	mustLink := func(target, rel string) {
		if err := os.Symlink(target, filepath.Join(dir, rel)); err != nil {
			fp.t.Fatal(err)
		}
	}
	mustWrite("comm", comm+"\n")
	// Dangling symlinks, like the kernel's ns links.
	mustLink("pid:[4026531836]", "ns/pid")
	mustLink("mnt:[4026531841]", "ns/mnt")
	// The kernel reports exe relative to the process root.
	mustLink(exe, "exe")
	mustLink(rootfs, "root")
	if _, err := os.Stat(rootfs + exe); err != nil {
		fp.writeFile(rootfs, exe, "exe:"+comm)
	}
	var sb strings.Builder
	sb.WriteString(fp.mapsLine(0, rootfs, exe, false))
	for i, l := range libs {
		sb.WriteString(fp.mapsLine(i+1, rootfs, l, false))
	}
	sb.WriteString("7ffff0000000-7ffff0021000 rw-p 00000000 00:00 0 [stack]\n")
	mustWrite("maps", sb.String())
}

// setMaps replaces procRoot/<pid>/maps with raw.
func (fp *fakeProc) setMaps(pid int, raw string) {
	fp.t.Helper()
	if err := os.WriteFile(filepath.Join(fp.procRoot, fmt.Sprint(pid), "maps"), []byte(raw), 0o644); err != nil {
		fp.t.Fatal(err)
	}
}

// removeProcess deletes procRoot/<pid>, as if the process exited.
func (fp *fakeProc) removeProcess(pid int) {
	fp.t.Helper()
	if err := os.RemoveAll(filepath.Join(fp.procRoot, fmt.Sprint(pid))); err != nil {
		fp.t.Fatal(err)
	}
}

// newTestProbe returns a monitor probe wired to the fixture with default
// config and no BPF dependencies: classifyExe always reports no stack.
func newTestProbe(t *testing.T, fp *fakeProc) *Probe {
	t.Helper()
	p, err := NewProbe()
	if err != nil {
		t.Fatal(err)
	}
	p.config = NewConfig()
	p.fs = fp.fs()
	p.classifyExeFn = func(string) Stack { return "" }
	return p
}

func TestProcFSResolveProcFromFixture(t *testing.T) {
	fp := newFakeProc(t)
	rootA := fp.newRootfs("a")
	fp.writeFile(rootA, "/usr/lib/libssl.so.3", "ssl-a")
	fp.addProcess(101, "curl", rootA, "/usr/bin/curl", "/usr/lib/libssl.so.3")

	pi, err := fp.fs().resolveProc(101)
	if err != nil {
		t.Fatalf("resolveProc: %v", err)
	}
	wantRoot := filepath.Join(fp.procRoot, "101", "root")
	if pi.Pid != 101 || pi.Comm != "curl" || pi.Exe != "/usr/bin/curl" || pi.Root != wantRoot ||
		pi.ExeResolved != wantRoot+"/usr/bin/curl" {
		t.Fatalf("unexpected ProcInfo %+v", pi)
	}
	if len(pi.Maps) != 2 || pi.Maps[0].Path != "/usr/bin/curl" || pi.Maps[1].Path != "/usr/lib/libssl.so.3" {
		t.Fatalf("unexpected maps %+v", pi.Maps)
	}
	if _, err := os.Stat(pi.ExeResolved); err != nil {
		t.Fatalf("ExeResolved not reachable through root: %v", err)
	}

	if _, err := fp.fs().resolveProc(999); err == nil {
		t.Fatal("resolveProc(999) = nil error for a missing process")
	}
}

func TestProcFSListPids(t *testing.T) {
	fp := newFakeProc(t)
	root := fp.newRootfs("a")
	fp.addProcess(7, "a", root, "/bin/a")
	fp.addProcess(42, "b", root, "/bin/b")
	for _, junk := range []string{"self", "sys", "0"} {
		if err := os.MkdirAll(filepath.Join(fp.procRoot, junk), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pids, err := fp.fs().listPids()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(pids)
	if !slices.Equal(pids, []int{7, 42}) {
		t.Fatalf("listPids = %v, want [7 42]", pids)
	}
	if _, err := (procFS{procRoot: filepath.Join(fp.base, "missing")}).listPids(); err == nil {
		t.Fatal("listPids on a missing root = nil error")
	}
}

func TestFileIDString(t *testing.T) {
	if got := (fileID{Dev: unix.Mkdev(0xfd, 1), Ino: 123456}).String(); got != "fd:01/123456" {
		t.Fatalf("String() = %q, want fd:01/123456", got)
	}
	if !(fileID{}).IsZero() || (fileID{Ino: 1}).IsZero() {
		t.Fatal("IsZero mismatch")
	}
}

func TestResolveTargetPath(t *testing.T) {
	fp := newFakeProc(t)
	fs := fp.fs()
	const lib = "/usr/lib/libssl.so.3"
	want := fileID{Dev: 1, Ino: 1}

	// Shared file: the rootfs copy is a hard link of the host file.
	shared := fp.newRootfs("shared")
	hostLib := fp.writeFile(fp.hostRoot, lib, "host")
	fp.hardLink(hostLib, shared, lib)
	fp.addProcess(1, "shared", shared, "/bin/app", lib)
	pi1, err := fs.resolveProc(1)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := fs.resolveTargetPath(pi1, lib, want, false); err != nil || got != fp.hostRoot+lib {
		t.Fatalf("shared file: got (%q, %v), want host path %q", got, err, fp.hostRoot+lib)
	}

	// Same path, different file: must use the process root.
	other := fp.newRootfs("other")
	fp.writeFile(other, lib, "container")
	fp.addProcess(2, "other", other, "/bin/app", lib)
	pi2, err := fs.resolveProc(2)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := fs.resolveTargetPath(pi2, lib, want, false); err != nil || got != pi2.Root+lib {
		t.Fatalf("different file: got (%q, %v), want root path %q", got, err, pi2.Root+lib)
	}

	// Absent on the host: process root.
	const only = "/opt/only/libgnutls.so.30"
	fp.writeFile(other, only, "only")
	if got, _, err := fs.resolveTargetPath(pi2, only, want, false); err != nil || got != pi2.Root+only {
		t.Fatalf("absent on host: got (%q, %v), want %q", got, err, pi2.Root+only)
	}

	// Deleted mapping: stale.
	if _, _, err := fs.resolveTargetPath(pi1, lib, want, true); !errors.Is(err, errStaleMapping) {
		t.Fatalf("deleted: err = %v, want errStaleMapping", err)
	}

	// Absent in the rootfs (process gone or file removed): error.
	if _, _, err := fs.resolveTargetPath(pi2, "/usr/lib/missing.so", want, false); err == nil {
		t.Fatal("absent in rootfs: err = nil")
	}
}

func TestResolveProcExeIdentityFromMaps(t *testing.T) {
	fp := newFakeProc(t)
	root := fp.newRootfs("a")
	fp.addProcess(10, "app", root, "/usr/bin/app")
	// Use a maps dev that differs from stat()'s st_dev, as on btrfs: ExeID
	// must come from maps, not from stat.
	fp.setMaps(10, "55d000000000-55d000001000 r-xp 00000000 00:29 777 /usr/bin/app\n"+
		"7f0000000000-7f0000001000 r-xp 00000000 00:29 888 /usr/lib/libc.so.6\n")
	pi, err := fp.fs().resolveProc(10)
	if err != nil {
		t.Fatal(err)
	}
	want := fileID{Dev: unix.Mkdev(0, 0x29), Ino: 777}
	if pi.ExeID != want || pi.ExeDeleted || pi.exeIDFromStat {
		t.Fatalf("ExeID = %v (deleted=%v fromStat=%v), want %v from maps", pi.ExeID, pi.ExeDeleted, pi.exeIDFromStat, want)
	}

	// Without the executable in maps, fall back to stat().
	fp.setMaps(10, "7f0000000000-7f0000001000 r-xp 00000000 00:29 888 /usr/lib/libc.so.6\n")
	pi, err = fp.fs().resolveProc(10)
	if err != nil {
		t.Fatal(err)
	}
	statID, err := fileIdentity(root + "/usr/bin/app")
	if err != nil {
		t.Fatal(err)
	}
	if pi.ExeID != statID || !pi.exeIDFromStat {
		t.Fatalf("fallback ExeID = %v (fromStat=%v), want %v", pi.ExeID, pi.exeIDFromStat, statID)
	}
}

func TestResolveProcDeletedExe(t *testing.T) {
	fp := newFakeProc(t)
	root := fp.newRootfs("a")
	fp.addProcess(11, "app", root, "/usr/bin/app")
	// Replace exe with the kernel's "(deleted)" form and mark the mapping.
	exeLink := filepath.Join(fp.procRoot, "11", "exe")
	if err := os.Remove(exeLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/app (deleted)", exeLink); err != nil {
		t.Fatal(err)
	}
	fp.setMaps(11, "55d000000000-55d000001000 r-xp 00000000 08:01 777 /usr/bin/app (deleted)\n")
	pi, err := fp.fs().resolveProc(11)
	if err != nil {
		t.Fatal(err)
	}
	if pi.Exe != "/usr/bin/app" || !pi.ExeDeleted || pi.ExeID != (fileID{Dev: unix.Mkdev(8, 1), Ino: 777}) {
		t.Fatalf("unexpected deleted-exe view: %+v", pi)
	}
	if len(pi.Maps) != 1 || !pi.Maps[0].Deleted {
		t.Fatalf("maps = %+v, want one deleted mapping", pi.Maps)
	}
}
