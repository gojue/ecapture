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
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// procFS locates the proc filesystem and the host root the monitor resolves
// processes and target files against. Production code uses defaultProcFS;
// tests point both roots into a t.TempDir() fixture.
type procFS struct {
	// procRoot is the proc mount, "/proc" in production.
	procRoot string
	// hostRoot prefixes host-namespace paths; empty in production.
	hostRoot string
}

var defaultProcFS = procFS{procRoot: "/proc"}

// path returns procRoot/<pid>/<rel>.
func (fs procFS) path(pid int, rel string) string {
	return fmt.Sprintf("%s/%d/%s", fs.procRoot, pid, rel)
}

// listPids returns the numeric entries of procRoot (thread-group leaders).
func (fs procFS) listPids() ([]int, error) {
	entries, err := os.ReadDir(fs.procRoot)
	if err != nil {
		return nil, err
	}
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

// resolveProc reads the procRoot/<pid> view needed to classify and attach.
func (fs procFS) resolveProc(pid int) (ProcInfo, error) {
	pi := ProcInfo{Pid: pid, Root: fs.path(pid, "root")}
	if b, err := os.ReadFile(fs.path(pid, "comm")); err == nil {
		pi.Comm = strings.TrimSpace(string(b))
	}
	exe, err := os.Readlink(fs.path(pid, "exe"))
	if err != nil || exe == "" {
		return pi, fmt.Errorf("cannot read %s: %w", fs.path(pid, "exe"), err)
	}
	pi.Exe = strings.TrimSuffix(exe, " (deleted)")
	pi.ExeDeleted = pi.Exe != exe
	pi.ExeResolved = pi.Root + pi.Exe

	if b, err := os.ReadFile(fs.path(pid, "maps")); err == nil {
		pi.Maps = parseMaps(b)
	}
	// The executable's identity comes from its own mapping so it lives in the
	// same (maps) domain as every library identity.
	for _, m := range pi.Maps {
		if m.Path == pi.Exe {
			pi.ExeID = m.ID
			pi.ExeDeleted = pi.ExeDeleted || m.Deleted
			break
		}
	}
	if pi.ExeID.IsZero() && !pi.ExeDeleted {
		// Not found in maps (unreadable maps, or a racing exec). Fall back to
		// stat(); this identity is only stable for dedup within the fallback
		// itself, since st_dev may differ from the maps dev.
		if id, err := fileIdentity(pi.ExeResolved); err == nil {
			pi.ExeID = id
			pi.exeIDFromStat = true
		}
	}
	return pi, nil
}

// errStaleMapping reports a mapping whose file was unlinked or replaced on
// disk: no path reaches the inode the process actually runs, so attaching to
// the current file would hook a different binary.
var errStaleMapping = errors.New("mapped file was replaced on disk")

// fileIdentity returns the stat() (st_dev, st_ino) of path. It is only
// comparable with other stat() identities, never with a maps fileID.
func fileIdentity(path string) (fileID, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return fileID{}, err
	}
	return fileID{Dev: uint64(st.Dev), Ino: st.Ino}, nil //nolint:unconvert // Dev width differs per arch.
}

// resolveTargetPath picks the path to attach to for the file a process maps
// at p (its in-namespace path) with maps identity want.
//
// The host path hostRoot+p is used only when stat() shows it is the very same
// file as pi.Root+p; otherwise (a container image shipping its own copy at
// the same path, or no such host file) the file is reached through the
// process root. Both sides are stat() results, so the comparison stays in one
// device-number domain. A deleted mapping fails with errStaleMapping.
//
// rootID is the stat() identity of pi.Root+p; callers may compare rootID.Ino
// with want.Ino for diagnostics (overlayfs with xino remaps st_ino).
func (fs procFS) resolveTargetPath(pi ProcInfo, p string, want fileID, deleted bool) (path string, rootID fileID, err error) {
	if deleted {
		return "", fileID{}, errStaleMapping
	}
	rootPath := pi.Root + p
	rootID, err = fileIdentity(rootPath)
	if err != nil {
		return "", fileID{}, fmt.Errorf("%s unreachable via root (want %s): %w", p, want, err)
	}
	hostPath := fs.hostRoot + p
	if hostID, err := fileIdentity(hostPath); err == nil && hostID == rootID {
		return hostPath, rootID, nil
	}
	return rootPath, rootID, nil
}
