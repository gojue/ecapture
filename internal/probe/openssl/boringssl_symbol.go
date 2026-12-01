// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package openssl

import (
	"bytes"
	"debug/elf"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"

	"github.com/ulikunitz/xz"
)

const (
	boringSSLKeylogSymbol = "_ZN4bssl14ssl_log_secretEPK6ssl_stPKcNS_4SpanIKhEE"
	maxMiniDebugInfoSize  = 32 << 20
)

// findBoringSSLKeylogAddress resolves BoringSSL's internal ssl_log_secret
// function from ELF symbols, a GNU debug companion, or Android mini debug data. The
// returned value is a file offset suitable for UprobeOptions.Address.
func findBoringSSLKeylogAddress(path string) (uint64, error) {
	lib, err := elf.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open BoringSSL ELF: %w", err)
	}
	defer func() {
		_ = lib.Close()
	}()

	if symbols, err := lib.Symbols(); err == nil {
		if offset, err := boringSSLKeylogOffset(lib.Progs, symbols); err == nil {
			return offset, nil
		}
	}

	var debugData []byte
	section := lib.Section(".gnu_debugdata")
	if section == nil {
		debugData, err = boringSSLDebugLink(lib, path)
		if err != nil {
			return 0, err
		}
	} else {
		compressed, err := section.Data()
		if err != nil {
			return 0, fmt.Errorf("read .gnu_debugdata: %w", err)
		}
		reader, err := xz.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return 0, fmt.Errorf("open .gnu_debugdata XZ stream: %w", err)
		}
		debugData, err = io.ReadAll(io.LimitReader(reader, maxMiniDebugInfoSize+1))
		if err != nil {
			return 0, fmt.Errorf("decompress .gnu_debugdata: %w", err)
		}
		if len(debugData) > maxMiniDebugInfoSize {
			return 0, fmt.Errorf("decompressed .gnu_debugdata exceeds %d bytes", maxMiniDebugInfoSize)
		}
	}

	miniDebug, err := elf.NewFile(bytes.NewReader(debugData))
	if err != nil {
		return 0, fmt.Errorf("parse BoringSSL debug ELF: %w", err)
	}
	defer func() {
		_ = miniDebug.Close()
	}()

	symbols, err := miniDebug.Symbols()
	if err != nil {
		return 0, fmt.Errorf("read BoringSSL debug symbols: %w", err)
	}
	return boringSSLKeylogOffset(lib.Progs, symbols)
}

func boringSSLKeylogOffset(programs []*elf.Prog, symbols []elf.Symbol) (uint64, error) {
	for _, symbol := range symbols {
		if symbol.Name != boringSSLKeylogSymbol || elf.ST_TYPE(symbol.Info) != elf.STT_FUNC {
			continue
		}
		return executableFileOffset(programs, symbol.Value)
	}

	return 0, fmt.Errorf("BoringSSL keylog symbol %q not found", boringSSLKeylogSymbol)
}

func executableFileOffset(programs []*elf.Prog, virtualAddress uint64) (uint64, error) {
	for _, program := range programs {
		if program.Type != elf.PT_LOAD || program.Flags&elf.PF_X == 0 {
			continue
		}
		if program.Vaddr <= virtualAddress && virtualAddress < program.Vaddr+program.Memsz {
			return virtualAddress - program.Vaddr + program.Off, nil
		}
	}
	return 0, fmt.Errorf("symbol address %#x is outside executable load segments", virtualAddress)
}

// GNU debug links name a local companion and bind it to the library with a CRC.
func boringSSLDebugLink(lib *elf.File, path string) ([]byte, error) {
	section := lib.Section(".gnu_debuglink")
	if section == nil {
		return nil, fmt.Errorf("BoringSSL ELF has no usable debug symbol table")
	}
	link, err := section.Data()
	if err != nil {
		return nil, fmt.Errorf("read .gnu_debuglink: %w", err)
	}
	end := bytes.IndexByte(link, 0)
	crcOffset := (end + 4) &^ 3
	if end <= 0 || crcOffset+4 > len(link) {
		return nil, fmt.Errorf("malformed .gnu_debuglink")
	}
	name := string(link[:end])
	if filepath.IsAbs(name) || name != filepath.Base(name) || name == "." || name == ".." {
		return nil, fmt.Errorf("invalid .gnu_debuglink filename")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	candidates := []string{
		filepath.Join(filepath.Dir(path), name),
		filepath.Join(filepath.Dir(path), ".debug", name),
		filepath.Join("/usr/lib/debug", filepath.Dir(absolute), name),
	}
	want := lib.ByteOrder.Uint32(link[crcOffset:])
	for _, candidate := range candidates {
		file, err := os.Open(candidate)
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxMiniDebugInfoSize+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || len(data) > maxMiniDebugInfoSize {
			continue
		}
		if crc32.ChecksumIEEE(data) == want {
			return data, nil
		}
	}
	return nil, fmt.Errorf("no matching BoringSSL debug companion %q", name)
}
