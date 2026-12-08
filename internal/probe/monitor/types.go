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

	"golang.org/x/sys/unix"
)

// Stack identifies the TLS implementation used by a process.
type Stack string

const (
	StackOpenSSL Stack = "openssl"
	StackGo      Stack = "go"
)

// HookSpec describes one uprobe link to attach for a target.
type HookSpec struct {
	Section  string // SEC() section name (informational)
	FuncName string // eBPF function name (EbpfFuncName)
	Symbol   string // symbol to attach to; empty when Address is used
	Address  uint64 // file offset when Symbol is empty
	Ret      bool   // uretprobe when true
}

// fileID identifies a mapped file by the (dev, ino) pair the kernel reports in
// /proc/<pid>/maps, i.e. file_inode(vma->vm_file). It is the attach dedup key.
//
// The dev half is the superblock s_dev as printed by maps. It must not be
// compared with stat()'s st_dev: on btrfs subvolumes and overlayfs the two
// differ for the same file. Compare maps identities only with maps
// identities, and stat results only with stat results.
type fileID struct {
	Dev uint64
	Ino uint64
}

// IsZero reports whether the identity is unknown.
func (id fileID) IsZero() bool { return id == fileID{} }

// String renders the identity as "MM:mm/ino" with hex major/minor, the way
// /proc/<pid>/maps prints the device (e.g. "fd:01/123456").
func (id fileID) String() string {
	return fmt.Sprintf("%02x:%02x/%d", unix.Major(id.Dev), unix.Minor(id.Dev), id.Ino)
}

// Target is a resolved attach point discovered for a running process.
type Target struct {
	Engine  string // Stack value
	Asset   string // bytecode asset base name, e.g. openssl_3_5_0_kern.o
	Path    string // file path to attach to (host path or /proc/<pid>/root + path)
	ID      fileID // dedup key, from /proc/<pid>/maps
	Version string
	Hooks   []HookSpec
}

// MapEntry is one mapped file of a process.
type MapEntry struct {
	Path    string // path as seen by the process, " (deleted)" stripped
	ID      fileID // (dev, ino) from maps; zero when unparsable
	Deleted bool   // the mapping's file was unlinked or replaced on disk
}

// ProcInfo is the resolved view of a /proc/<pid> entry.
type ProcInfo struct {
	Pid         int
	Comm        string
	Exe         string // /proc/<pid>/exe target (path inside the process mount ns)
	ExeResolved string // /proc/<pid>/root + Exe, usable for ELF inspection
	ExeID       fileID // identity of the mapped executable
	ExeDeleted  bool   // the executable was unlinked or replaced on disk
	Root        string // /proc/<pid>/root
	Maps        []MapEntry

	// exeIDFromStat marks an ExeID taken from stat() because the executable
	// was not found in maps (logged at debug level by discovery).
	exeIDFromStat bool
}
