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

package mysql

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testSym56 = "_Z16dispatch_command19enum_server_commandP3THDPcjbb"
	testSym57 = "_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command"
)

// writeTestELF writes a minimal ELF64 file with an optional .rodata section
// and an optional dynamic symbol table holding the given function names.
func writeTestELF(t *testing.T, rodata []byte, dynsyms []string) string {
	t.Helper()

	type section struct {
		name    string
		typ     elf.SectionType
		data    []byte
		link    uint32
		entsize uint64
	}

	sections := []section{{}}
	if rodata != nil {
		sections = append(sections, section{name: ".rodata", typ: elf.SHT_PROGBITS, data: rodata})
	}
	if dynsyms != nil {
		dynstr := []byte{0}
		symtab := new(bytes.Buffer)
		if err := binary.Write(symtab, binary.LittleEndian, elf.Sym64{}); err != nil {
			t.Fatal(err)
		}
		for _, name := range dynsyms {
			sym := elf.Sym64{
				Name:  uint32(len(dynstr)),
				Info:  elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC),
				Shndx: uint16(elf.SHN_ABS),
				Value: 0x1000,
			}
			dynstr = append(dynstr, append([]byte(name), 0)...)
			if err := binary.Write(symtab, binary.LittleEndian, sym); err != nil {
				t.Fatal(err)
			}
		}
		strIndex := uint32(len(sections))
		sections = append(sections,
			section{name: ".dynstr", typ: elf.SHT_STRTAB, data: dynstr},
			section{name: ".dynsym", typ: elf.SHT_DYNSYM, data: symtab.Bytes(), link: strIndex, entsize: elf.Sym64Size},
		)
	}

	shstrtab := []byte{0}
	nameOffsets := make([]uint32, len(sections)+1)
	for i := 1; i < len(sections); i++ {
		nameOffsets[i] = uint32(len(shstrtab))
		shstrtab = append(shstrtab, append([]byte(sections[i].name), 0)...)
	}
	nameOffsets[len(sections)] = uint32(len(shstrtab))
	shstrtab = append(shstrtab, []byte(".shstrtab\x00")...)
	sections = append(sections, section{name: ".shstrtab", typ: elf.SHT_STRTAB, data: shstrtab})

	const headerSize = 64
	body := new(bytes.Buffer)
	offsets := make([]uint64, len(sections))
	for i := 1; i < len(sections); i++ {
		offsets[i] = uint64(headerSize + body.Len())
		body.Write(sections[i].data)
		for body.Len()%8 != 0 {
			body.WriteByte(0)
		}
	}
	shoff := uint64(headerSize + body.Len())

	hdr := elf.Header64{
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     shoff,
		Ehsize:    headerSize,
		Phentsize: 56,
		Shentsize: 64,
		Shnum:     uint16(len(sections)),
		Shstrndx:  uint16(len(sections) - 1),
	}
	copy(hdr.Ident[:], elf.ELFMAG)
	hdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	hdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	hdr.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)

	out := new(bytes.Buffer)
	if err := binary.Write(out, binary.LittleEndian, hdr); err != nil {
		t.Fatal(err)
	}
	out.Write(body.Bytes())
	for i, s := range sections {
		sh := elf.Section64{}
		if i > 0 {
			sh = elf.Section64{
				Name:      nameOffsets[i],
				Type:      uint32(s.typ),
				Off:       offsets[i],
				Size:      uint64(len(s.data)),
				Link:      s.link,
				Addralign: 1,
				Entsize:   s.entsize,
			}
			if s.typ == elf.SHT_DYNSYM {
				sh.Info = 1
				sh.Addralign = 8
			}
		}
		if err := binary.Write(out, binary.LittleEndian, sh); err != nil {
			t.Fatal(err)
		}
	}

	path := filepath.Join(t.TempDir(), "mysqld")
	if err := os.WriteFile(path, out.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func rodataWith(version string) []byte {
	return []byte("\x00some unrelated string\x00" + version + "\x00another\x00")
}

func TestWriteTestELFIsReadable(t *testing.T) {
	path := writeTestELF(t, rodataWith("mysqld-8.0.36"), []string{testSym57})
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if f.Section(".rodata") == nil {
		t.Fatal("missing .rodata")
	}
	syms, err := f.DynamicSymbols()
	if err != nil {
		t.Fatal(err)
	}
	if len(syms) != 1 || syms[0].Name != testSym57 {
		t.Fatalf("dynamic symbols = %+v", syms)
	}
}

func newTestConfig(path string) *Config {
	cfg := NewConfig()
	cfg.MysqlPath = path
	return cfg
}

func TestFuncnameKeepsDetectedVersion(t *testing.T) {
	tests := []struct {
		name     string
		rodata   []byte
		dynsyms  []string
		funcName string
		offset   uint64
		want     MysqlVersion
	}{
		{name: "funcname rodata 8.0", rodata: rodataWith("mysqld-8.0.36"), funcName: testSym57, want: MysqlVersion80},
		{name: "funcname rodata 5.7", rodata: rodataWith("mysqld-5.7.44"), funcName: "dispatch_command", want: MysqlVersion57},
		{name: "funcname COM_DATA symbol", funcName: testSym57, want: MysqlVersion57},
		{name: "funcname 5.6 symbol", funcName: testSym56, want: MysqlVersion56},
		{name: "offset rodata 8.0", rodata: rodataWith("mysqld-8.0.36"), offset: 0x710410, want: MysqlVersion80},
		{name: "offset dynsym COM_DATA", dynsyms: []string{testSym57}, offset: 0x710410, want: MysqlVersion57},
		{name: "offset dynsym 5.6", dynsyms: []string{testSym56}, offset: 0x710410, want: MysqlVersion56},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newTestConfig(writeTestELF(t, tt.rodata, tt.dynsyms))
			cfg.FuncName = tt.funcName
			cfg.Offset = tt.offset
			for i := 0; i < 2; i++ { // Validate must be idempotent
				if err := cfg.Validate(); err != nil {
					t.Fatalf("Validate() #%d error = %v", i+1, err)
				}
				if cfg.Version != tt.want {
					t.Fatalf("Validate() #%d version = %v, want %v", i+1, cfg.Version, tt.want)
				}
			}
			if tt.offset > 0 && tt.funcName == "" && cfg.FuncName != ignoredFuncName {
				t.Fatalf("FuncName = %q, want %q", cfg.FuncName, ignoredFuncName)
			}
			if tt.funcName != "" && cfg.FuncName != tt.funcName {
				t.Fatalf("FuncName = %q, want user value %q", cfg.FuncName, tt.funcName)
			}
		})
	}
}

func TestFuncnameUnknownVersionFails(t *testing.T) {
	for _, tc := range []struct {
		name     string
		funcName string
		offset   uint64
	}{
		{name: "funcname", funcName: "my_dispatch"},
		{name: "offset", offset: 0x710410},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newTestConfig(writeTestELF(t, rodataWith("nothing-here"), nil))
			cfg.FuncName = tc.funcName
			cfg.Offset = tc.offset
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() accepted unknown version, got %v", cfg.Version)
			}
			if !strings.Contains(err.Error(), "--mysql-version") {
				t.Fatalf("error %q does not mention --mysql-version", err)
			}
		})
	}
}

func TestMysqlVersionFlagOverrides(t *testing.T) {
	tests := []struct {
		name     string
		rodata   []byte
		dynsyms  []string
		funcName string
		offset   uint64
		override string
		want     MysqlVersion
	}{
		{name: "overrides rodata", rodata: rodataWith("mysqld-8.0.36"), dynsyms: []string{testSym57}, override: "57", want: MysqlVersion57},
		{name: "overrides symbol", dynsyms: []string{testSym56}, override: "80", want: MysqlVersion80},
		{name: "rescues unknown offset", rodata: rodataWith("nothing-here"), offset: 0x1234, override: "80", want: MysqlVersion80},
		{name: "forces 56 with funcname", rodata: rodataWith("mysqld-8.0.36"), funcName: "x", override: "56", want: MysqlVersion56},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newTestConfig(writeTestELF(t, tt.rodata, tt.dynsyms))
			cfg.FuncName = tt.funcName
			cfg.Offset = tt.offset
			cfg.VersionOverride = tt.override
			for i := 0; i < 2; i++ {
				if err := cfg.Validate(); err != nil {
					t.Fatalf("Validate() #%d error = %v", i+1, err)
				}
				if cfg.Version != tt.want {
					t.Fatalf("Validate() #%d version = %v, want %v", i+1, cfg.Version, tt.want)
				}
			}
		})
	}

	t.Run("invalid value", func(t *testing.T) {
		cfg := newTestConfig(writeTestELF(t, nil, []string{testSym57}))
		cfg.VersionOverride = "8.0"
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate() accepted invalid --mysql-version")
		}
	})
}

func TestAutoDetectVersion(t *testing.T) {
	tests := []struct {
		name     string
		rodata   []byte
		dynsyms  []string
		want     MysqlVersion
		wantInfo string
	}{
		{name: "5.6 symbol", dynsyms: []string{testSym56}, want: MysqlVersion56, wantInfo: "mysqld-5.6"},
		{name: "COM_DATA without rodata", dynsyms: []string{testSym57}, want: MysqlVersion57, wantInfo: "mysqld-5.7+"},
		{name: "COM_DATA rodata 8.0", rodata: rodataWith("mysqld-8.0.36"), dynsyms: []string{testSym57}, want: MysqlVersion80, wantInfo: "mysqld-8.0.36"},
		{name: "COM_DATA rodata 5.7", rodata: rodataWith("mysqld-5.7.44"), dynsyms: []string{testSym57}, want: MysqlVersion57, wantInfo: "mysqld-5.7.44"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newTestConfig(writeTestELF(t, tt.rodata, tt.dynsyms))
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			if cfg.FuncName != tt.dynsyms[0] {
				t.Fatalf("FuncName = %q, want %q", cfg.FuncName, tt.dynsyms[0])
			}
			if cfg.Version != tt.want || cfg.VersionInfo != tt.wantInfo {
				t.Fatalf("version = %v/%q, want %v/%q", cfg.Version, cfg.VersionInfo, tt.want, tt.wantInfo)
			}
		})
	}

	t.Run("no symbol", func(t *testing.T) {
		cfg := newTestConfig(writeTestELF(t, nil, []string{"unrelated"}))
		if err := cfg.Validate(); err == nil {
			t.Fatal("Validate() accepted binary without dispatch_command")
		}
	})
}

func TestDetectMysqlVersionRodata(t *testing.T) {
	c := NewConfig()
	tests := []struct {
		name     string
		data     []byte
		want     MysqlVersion
		wantInfo string
	}{
		{name: "empty", data: nil, want: MysqlVersionUnknown},
		{name: "8.0", data: rodataWith("mysqld-8.0.36"), want: MysqlVersion80, wantInfo: "mysqld-8.0.36"},
		{name: "5.7", data: rodataWith("mysqld-5.7.44"), want: MysqlVersion57, wantInfo: "mysqld-5.7.44"},
		{name: "too long string skipped", data: []byte("\x00a very long prefix mysqld-8.0.36\x00"), want: MysqlVersionUnknown},
		{name: "long then valid", data: []byte("\x00a very long prefix mysqld-8.0.36\x00mysqld-8.0.11\x00"), want: MysqlVersion80, wantInfo: "mysqld-8.0.11"},
		{name: "first in order wins", data: []byte("\x00mysqld-5.7.44\x00mysqld-8.0.36\x00"), want: MysqlVersion57, wantInfo: "mysqld-5.7.44"},
		{name: "no trailing nul", data: []byte("\x00mysqld-8.0.36"), want: MysqlVersion80, wantInfo: "mysqld-8.0.36"},
		{name: "no leading nul", data: []byte("mysqld-8.0.36\x00"), want: MysqlVersion80, wantInfo: "mysqld-8.0.36"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, info := c.detectMysqlVersion(tt.data)
			if got != tt.want || info != tt.wantInfo {
				t.Fatalf("detectMysqlVersion() = %v/%q, want %v/%q", got, info, tt.want, tt.wantInfo)
			}
		})
	}
}
