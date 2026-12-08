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
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func BenchmarkParseMaps(b *testing.B) {
	sample := benchmarkMapsSample(1000)
	b.ReportAllocs()
	b.SetBytes(int64(len(sample)))
	b.ResetTimer()
	for range b.N {
		_ = parseMaps(sample)
	}
}

func benchmarkMapsSample(lines int) []byte {
	var sb strings.Builder
	for i := range lines {
		base := uint64(0x7f0000000000) + uint64(i)*0x100000
		switch i % 4 {
		case 0:
			fmt.Fprintf(&sb, "%x-%x r-xp 00000000 08:01 %d /usr/lib/x86_64-linux-gnu/libssl.so.3\n", base, base+0x100000, 100000+i)
		case 1:
			fmt.Fprintf(&sb, "%x-%x r--p 00000000 08:01 %d /usr/lib/x86_64-linux-gnu/libc.so.6\n", base, base+0x100000, 100000+i)
		case 2:
			fmt.Fprintf(&sb, "%x-%x rw-p 00000000 00:00 0 \n", base, base+0x100000)
		case 3:
			fmt.Fprintf(&sb, "%x-%x rw-p 00000000 00:00 0 [heap]\n", base, base+0x100000)
		}
	}
	return []byte(sb.String())
}

func TestParseMaps(t *testing.T) {
	input := "" +
		"7f0000000000-7f0000100000 r-xp 00000000 08:01 111111 /usr/lib/x86_64-linux-gnu/libssl.so.3\n" +
		"7f0000100000-7f0000200000 r--p 00000000 08:01 222222 /usr/lib/libfoo.so (deleted)\n" +
		"7f0000200000-7f0000300000 rw-p 00000000 00:00 0\n" +
		"7f0000300000-7f0000400000 rw-p 00000000 00:00 0 [stack]\n" +
		"7f0000400000-7f0000500000 r-xp 00000000 08:01 333333\n" +
		"\n"

	got := parseMaps([]byte(input))
	sda1 := unix.Mkdev(8, 1)
	want := []MapEntry{
		{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", ID: fileID{Dev: sda1, Ino: 111111}},
		{Path: "/usr/lib/libfoo.so", ID: fileID{Dev: sda1, Ino: 222222}, Deleted: true},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parseMaps() = %+v, want %+v", got, want)
	}
}

func TestParseMapsNonNumericInode(t *testing.T) {
	got := parseMaps([]byte("7f0000000000-7f0000100000 r-xp 00000000 08:01 notanumber /usr/lib/libssl.so.3\n"))
	want := []MapEntry{{Path: "/usr/lib/libssl.so.3"}}
	if !slices.Equal(got, want) {
		t.Fatalf("parseMaps() = %+v, want %+v", got, want)
	}
}

func TestProcInfoFindLib(t *testing.T) {
	pi := ProcInfo{Maps: []MapEntry{
		{Path: "/usr/lib/libssl.so.3", ID: fileID{Dev: 1, Ino: 10}},
		{Path: "/opt/custom/libgnutls.so.30", ID: fileID{Dev: 1, Ino: 20}},
	}}

	if m, ok := pi.findLib("libssl.so"); !ok || m.ID.Ino != 10 {
		t.Errorf("findLib(libssl.so) = %+v, %v; want Ino 10, true", m, ok)
	}
	if m, ok := pi.findLib("libgnutls.so"); !ok || m.ID.Ino != 20 {
		t.Errorf("findLib(libgnutls.so) = %+v, %v; want Ino 20, true", m, ok)
	}
	if m, ok := pi.findLib("libcrypto"); ok {
		t.Errorf("findLib(libcrypto) = %+v, %v; want zero value, false", m, ok)
	}
}

func TestClassifyByMappedLibraries(t *testing.T) {
	tests := []struct {
		name string
		maps []MapEntry
		want []Stack
	}{
		{
			name: "openssl",
			maps: []MapEntry{{Path: "/usr/lib/libssl.so.3", ID: fileID{Dev: 1, Ino: 1}}},
			want: []Stack{StackOpenSSL},
		},
		{
			name: "none",
			maps: []MapEntry{{Path: "/usr/lib/libc.so.6", ID: fileID{Dev: 1, Ino: 3}}},
			want: nil,
		},
		{
			name: "no maps",
			maps: nil,
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// ExeResolved is intentionally empty so classifyExe performs no ELF
			// inspection and the result is driven purely by the mapped libraries.
			got := classifyWith(ProcInfo{Maps: tt.maps}, classifyExe)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("classifyWith() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestClassifyLibssl3NotOpenSSL asserts that NSS's libssl3.so is not
// classified as OpenSSL: the "libssl.so" substring must not match it.
func TestClassifyLibssl3NotOpenSSL(t *testing.T) {
	pi := ProcInfo{Maps: []MapEntry{
		{Path: "/usr/lib64/libssl3.so", ID: fileID{Dev: 1, Ino: 1}},
	}}
	if got := classifyWith(pi, classifyExe); slices.Contains(got, StackOpenSSL) {
		t.Errorf("classifyWith(%+v) = %v, must not contain %q for libssl3.so", pi.Maps, got, StackOpenSSL)
	}
	if _, ok := pi.findLib("libssl.so"); ok {
		t.Error(`findLib("libssl.so") matched "libssl3.so", want no match`)
	}
}

func TestMapLineFieldsDev(t *testing.T) {
	const prefix = "7f0000000000-7f0000100000 r-xp 00000000 "
	tests := []struct {
		name        string
		line        string
		wantPath    string
		wantID      fileID
		wantDeleted bool
		wantOK      bool
	}{
		{"sda1", prefix + "08:01 1234 /usr/lib/libssl.so.3", "/usr/lib/libssl.so.3", fileID{unix.Mkdev(8, 1), 1234}, false, true},
		{"device-mapper", prefix + "fd:00 99 /usr/lib/libssl.so.3", "/usr/lib/libssl.so.3", fileID{unix.Mkdev(0xfd, 0), 99}, false, true},
		{"anon dev btrfs", prefix + "00:1c 7 /usr/lib64/libc.so.6", "/usr/lib64/libc.so.6", fileID{unix.Mkdev(0, 0x1c), 7}, false, true},
		{"wide major", prefix + "103:5 8 /lib/libgnutls.so.30", "/lib/libgnutls.so.30", fileID{unix.Mkdev(0x103, 5), 8}, false, true},
		{"deleted", prefix + "08:01 55 /usr/lib/libssl.so.3 (deleted)", "/usr/lib/libssl.so.3", fileID{unix.Mkdev(8, 1), 55}, true, true},
		{"path with spaces", prefix + "08:01 56 /opt/my app/libssl.so", "/opt/my app/libssl.so", fileID{unix.Mkdev(8, 1), 56}, false, true},
		{"dev not hex", prefix + "zz:01 1234 /usr/lib/libssl.so.3", "/usr/lib/libssl.so.3", fileID{}, false, true},
		{"dev no colon", prefix + "0801 1234 /usr/lib/libssl.so.3", "/usr/lib/libssl.so.3", fileID{}, false, true},
		{"anonymous", prefix + "00:00 0", "", fileID{}, false, false},
		{"pseudo path", prefix + "00:00 0 [vdso]", "", fileID{}, false, false},
		{"empty", "", "", fileID{}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, id, deleted, ok := mapLineFields([]byte(tt.line))
			if string(path) != tt.wantPath || id != tt.wantID || deleted != tt.wantDeleted || ok != tt.wantOK {
				t.Fatalf("mapLineFields(%q) = (%q, %v, %v, %v), want (%q, %v, %v, %v)",
					tt.line, path, id, deleted, ok, tt.wantPath, tt.wantID, tt.wantDeleted, tt.wantOK)
			}
		})
	}
}
