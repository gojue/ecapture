// Copyright 2024 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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

package gotls

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"testing"
)

func TestSymbolTextOffset(t *testing.T) {
	t.Parallel()

	text := &elf.Section{SectionHeader: elf.SectionHeader{
		Addr:   0x401000,
		Offset: 0x1000,
		Size:   0x800000,
	}}

	tests := []struct {
		name  string
		entry uint64
		mode  symbolEntryMode
		want  uint64
	}{
		{name: "virtual address", entry: 0x5890e0, mode: symbolEntryVirtualAddress, want: 0x1880e0},
		{name: "text relative", entry: 0x1880e0, mode: symbolEntryTextRelative, want: 0x1880e0},
		{name: "overlapping relative address", entry: 0x500000, mode: symbolEntryTextRelative, want: 0x500000},
		{name: "same value as virtual address", entry: 0x500000, mode: symbolEntryVirtualAddress, want: 0xff000},
		{name: "first virtual text byte", entry: 0x401000, mode: symbolEntryVirtualAddress, want: 0},
		{name: "first relative text byte", entry: 0, mode: symbolEntryTextRelative, want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := symbolTextOffset(tt.entry, text, tt.mode)
			if err != nil {
				t.Fatalf("symbolTextOffset() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("symbolTextOffset() = %#x, want %#x", got, tt.want)
			}
		})
	}
}

func TestSymbolTextOffsetRejectsOutOfRangeEntry(t *testing.T) {
	t.Parallel()

	text := &elf.Section{SectionHeader: elf.SectionHeader{
		Addr: 0x401000,
		Size: 0x1000,
	}}
	if _, err := symbolTextOffset(0x900000, text, symbolEntryVirtualAddress); err == nil {
		t.Fatal("symbolTextOffset() error = nil, want out-of-range error")
	}
}

func TestPclnUsesRelativeFunctionOffsets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		magic uint32
		want  bool
	}{
		{name: "Go 1.12", magic: go12PCLnTabMagic, want: false},
		{name: "Go 1.16", magic: go116PCLnTabMagic, want: false},
		{name: "Go 1.18", magic: go118PCLnTabMagic, want: true},
		{name: "Go 1.20 and newer", magic: go120PCLnTabMagic, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := make([]byte, 4)
			binary.LittleEndian.PutUint32(data, tt.magic)
			if got := pclnUsesRelativeFunctionOffsets(data); got != tt.want {
				t.Fatalf("pclnUsesRelativeFunctionOffsets() = %t, want %t", got, tt.want)
			}
		})
	}
}

// External linkers can put native startup code before runtime.text while the
// pclntab header remains unrelocated. Function entries are relative to Go text.
func TestReadTableGoTextBase(t *testing.T) {
	for _, tt := range []struct {
		name           string
		prefix, header uint64
		symbols        bool
	}{
		{"internal", 0, 0, true},
		{"external unrelocated", 0x100, 0, true},
		{"external relocated", 0x100, 0x401100, false},
		{"stripped internal", 0, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := symbolTestELF(t, tt.prefix, tt.header, tt.symbols)
			c := &Config{goElf: f, BuildInfo: &buildinfo.BuildInfo{GoVersion: "go1.26.0"}}
			var err error
			c.goSymTab, err = c.ReadTable()
			if err != nil {
				t.Fatal(err)
			}
			want := f.Section(".text").Offset + tt.prefix + 0x20
			got, err := c.findSymbolAddr("example.Target")
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("entry offset = %#x, want %#x", got, want)
			}

		})
	}
}

func symbolTestELF(t *testing.T, prefix, textStart uint64, symbols bool) *elf.File {
	t.Helper()
	// A one-function Go 1.20+ pclntab; _func follows its three-word functab.
	pcln := make([]byte, 128)
	binary.LittleEndian.PutUint32(pcln, go120PCLnTabMagic)
	pcln[6], pcln[7] = 1, 8
	for i, word := range []uint64{1, 0, textStart, 72, 88, 88, 88, 88} {
		binary.LittleEndian.PutUint64(pcln[8+i*8:], word)
	}
	copy(pcln[72:], "example.Target\x00")
	for i, word := range []uint32{0x20, 12, 0x21, 0x20} {
		binary.LittleEndian.PutUint32(pcln[88+i*4:], word)
	}
	text := make([]byte, 0x200)
	names := []byte("\x00.shstrtab\x00.text\x00.gopclntab\x00.symtab\x00.strtab\x00")
	var image bytes.Buffer
	image.Write(make([]byte, 64))
	sections := []elf.Section64{{}}
	add := func(name string, typ elf.SectionType, addr uint64, data []byte) {
		sections = append(sections, elf.Section64{
			Name: uint32(bytes.Index(names, []byte(name+"\x00"))), Type: uint32(typ),
			Addr: addr, Off: uint64(image.Len()), Size: uint64(len(data)), Addralign: 1,
		})
		image.Write(data)
	}
	add(".shstrtab", elf.SHT_STRTAB, 0, names)
	add(".text", elf.SHT_PROGBITS, 0x401000, text)
	add(".gopclntab", elf.SHT_PROGBITS, 0, pcln)
	var symtab bytes.Buffer
	write := func(dst *bytes.Buffer, value any) {
		if err := binary.Write(dst, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	write(&symtab, elf.Sym64{})
	write(&symtab, elf.Sym64{Name: 1, Shndx: 2, Value: 0x401000 + prefix})
	add(".symtab", elf.SHT_SYMTAB, 0, symtab.Bytes())
	sections[4].Link, sections[4].Entsize = 5, 24
	if !symbols {
		sections[4].Type = uint32(elf.SHT_PROGBITS)
	}
	add(".strtab", elf.SHT_STRTAB, 0, []byte("\x00runtime.text\x00"))
	header := elf.Header64{Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64),
		Version: 1, Shoff: uint64(image.Len()), Ehsize: 64, Shentsize: 64,
		Shnum: uint16(len(sections)), Shstrndx: 1}
	copy(header.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1})
	for _, section := range sections {
		write(&image, section)
	}
	var h bytes.Buffer
	write(&h, header)
	copy(image.Bytes(), h.Bytes())
	f, err := elf.NewFile(bytes.NewReader(image.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return f
}
