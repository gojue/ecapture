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
	"bytes"
	"debug/elf"
	"strings"

	"golang.org/x/sys/unix"
)

// mapsDeletedSuffix is the marker the kernel appends to a mapping whose backing
// file was unlinked. Hoisted so parseMaps does not reallocate it per line.
var mapsDeletedSuffix = []byte(" (deleted)")

// parseMaps parses /proc/<pid>/maps into the file-backed mappings. It scans the
// raw bytes line by line instead of strings.Split/Fields, which allocated a
// slice per line; this runs on every exec event, so the savings are material.
func parseMaps(b []byte) []MapEntry {
	var out []MapEntry
	for len(b) > 0 {
		var line []byte
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			line, b = b, nil
		}
		path, id, deleted, ok := mapLineFields(line)
		if !ok {
			continue
		}
		out = append(out, MapEntry{Path: string(path), ID: id, Deleted: deleted})
	}
	return out
}

// mapLineFields extracts the pathname (field 6) and the (dev, inode) identity
// (fields 4 and 5) from one /proc/<pid>/maps line:
// "address perms offset dev inode pathname". Only lines whose pathname is
// absolute are reported. A " (deleted)" suffix is stripped from the path and
// reported through deleted. When dev or inode cannot be parsed, id is zero.
func mapLineFields(line []byte) (path []byte, id fileID, deleted, ok bool) {
	i := 0
	// Skip address, perms and offset.
	for f := 0; f < 3; f++ {
		for i < len(line) && line[i] == ' ' {
			i++
		}
		for i < len(line) && line[i] != ' ' {
			i++
		}
	}
	// Field 4: dev ("MM:mm", hex).
	for i < len(line) && line[i] == ' ' {
		i++
	}
	devStart := i
	for i < len(line) && line[i] != ' ' {
		i++
	}
	dev, devOK := parseDevField(line[devStart:i])
	// Field 5: inode.
	for i < len(line) && line[i] == ' ' {
		i++
	}
	inodeStart := i
	for i < len(line) && line[i] != ' ' {
		i++
	}
	inode := parseUint(line[inodeStart:i])
	// Field 6: pathname (the rest of the line).
	for i < len(line) && line[i] == ' ' {
		i++
	}
	if i >= len(line) || line[i] != '/' {
		return nil, fileID{}, false, false
	}
	path = line[i:]
	if bytes.HasSuffix(path, mapsDeletedSuffix) {
		path = path[:len(path)-len(mapsDeletedSuffix)]
		deleted = true
	}
	if devOK && inode != 0 {
		id = fileID{Dev: dev, Ino: inode}
	}
	return path, id, deleted, true
}

// parseDevField parses the maps device field "MM:mm" (hexadecimal major and
// minor, either of which may exceed two digits) into a dev_t.
func parseDevField(b []byte) (uint64, bool) {
	colon := bytes.IndexByte(b, ':')
	if colon <= 0 || colon == len(b)-1 {
		return 0, false
	}
	major, ok := parseHex(b[:colon])
	if !ok {
		return 0, false
	}
	minor, ok := parseHex(b[colon+1:])
	if !ok {
		return 0, false
	}
	return unix.Mkdev(major, minor), true
}

// parseHex parses a short non-empty hexadecimal number into a uint32.
func parseHex(b []byte) (uint32, bool) {
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	var n uint32
	for _, c := range b {
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			return 0, false
		}
		n = n<<4 | uint32(v)
	}
	return n, true
}

// parseUint parses a non-negative decimal integer, returning 0 on any non-digit
// input (mirroring the ignored strconv.ParseUint error).
func parseUint(b []byte) uint64 {
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + uint64(c-'0')
	}
	return n
}

func (pi ProcInfo) findLib(substr string) (MapEntry, bool) {
	for _, m := range pi.Maps {
		if strings.Contains(m.Path, substr) {
			return m, true
		}
	}
	return MapEntry{}, false
}

// classifyWith classifies pi from its mapped libraries plus exe(ExeResolved),
// which reports the stack implemented by the executable itself, if any.
func classifyWith(pi ProcInfo, exe func(string) Stack) []Stack {
	var out []Stack
	if _, ok := pi.findLib("libssl.so"); ok {
		out = append(out, StackOpenSSL)
	}
	if s := exe(pi.ExeResolved); s != "" {
		out = append(out, s)
	}
	return out
}

func classifyExe(resolved string) Stack {
	f, err := elf.Open(resolved)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if f.Section(".gopclntab") != nil || f.Section(".data.rel.ro.gopclntab") != nil {
		return StackGo
	}
	return ""
}
