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

package openssl

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLibcryptoFallbackPath(t *testing.T) {
	// Mirrored soname when DT_NEEDED is unavailable (non-ELF fixture).
	dir := t.TempDir()
	libssl := filepath.Join(dir, "libssl.so.4")
	if err := os.WriteFile(libssl, []byte("not an elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	mirrored := filepath.Join(dir, "libcrypto.so.4")
	if err := os.WriteFile(mirrored, []byte("not an elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := libcryptoFallbackPath(libssl)
	if !ok || got != mirrored {
		t.Fatalf("libcryptoFallbackPath() = (%q, %v), want (%q, true)", got, ok, mirrored)
	}

	// No sibling libcrypto: no fallback.
	if _, ok := libcryptoFallbackPath(filepath.Join(dir, "libssl.so.9")); ok {
		t.Fatal("libcryptoFallbackPath() returned a fallback without a sibling libcrypto")
	}

	// Non-libssl paths are not rewritten.
	if _, ok := libcryptoFallbackPath(mirrored); ok {
		t.Fatal("libcryptoFallbackPath() rewrote a non-libssl path")
	}
}

func TestSslVersionBpfMapOpenSSL40(t *testing.T) {
	for _, key := range []string{"openssl 4.0.0", "openssl 4.0.2", LinuxDefaultFilename40} {
		if got := sslVersionBpfMap[key]; got != "openssl_3_5_0_kern.o" {
			t.Errorf("%s maps to %q, want openssl_3_5_0_kern.o", key, got)
		}
	}
}

// writeVersionlessELF writes a minimal ELF64 shared object for the host
// architecture whose .rodata holds rodata. detectOpenssl accepts it as a
// library and finds only what rodata contains.
func writeVersionlessELF(t *testing.T, path string, rodata []byte) {
	t.Helper()
	machine := map[string]elf.Machine{
		"amd64":   elf.EM_X86_64,
		"arm64":   elf.EM_AARCH64,
		"loong64": elf.EM_LOONGARCH,
	}[runtime.GOARCH]
	if machine == 0 {
		t.Skipf("no ELF machine for GOARCH %s", runtime.GOARCH)
	}

	const ehSize, shSize = 64, 64
	shstrtab := []byte("\x00.rodata\x00.shstrtab\x00")
	rodataOff := uint64(ehSize)
	strOff := rodataOff + uint64(len(rodata))
	shOff := strOff + uint64(len(shstrtab))

	var buf bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	header := elf.Header64{
		Type:      uint16(elf.ET_DYN),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     shOff,
		Ehsize:    ehSize,
		Shentsize: shSize,
		Shnum:     3,
		Shstrndx:  2,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	write(header)
	buf.Write(rodata)
	buf.Write(shstrtab)
	write(elf.Section64{})
	write(elf.Section64{Name: 1, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Off: rodataOff, Size: uint64(len(rodata)), Addralign: 1})
	write(elf.Section64{Name: 9, Type: uint32(elf.SHT_STRTAB), Off: strOff, Size: uint64(len(shstrtab)), Addralign: 1})

	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestGetSslBpfFileSiblingLibcrypto runs the whole detection entry point on
// fixture libraries: the version comes from the sibling libcrypto when libssl
// has none, and the path-based default still keys on the libssl path when
// neither library carries a version string.
func TestGetSslBpfFileSiblingLibcrypto(t *testing.T) {
	noVersion := []byte("no version string here\x00")
	tests := []struct {
		name, soname, cryptoRodata string
		wantVersion, wantFile      string
	}{
		{"so.4 without any version string", "4", "", LinuxDefaultFilename40, "openssl_3_5_0_kern.o"},
		{"so.3 without any version string", "3", "", LinuxDefaultFilename30, "openssl_3_0_0_kern.o"},
		{"so.4 version in libcrypto", "4", "OpenSSL 4.0.2 1 Jan 2026\x00", "openssl 4.0.2", "openssl_3_5_0_kern.o"},
		{"so.3 version in libcrypto", "3", "OpenSSL 3.2.4 1 Jan 2026\x00", "openssl 3.2.4", "openssl_3_2_4_kern.o"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			libssl := filepath.Join(dir, "libssl.so."+tt.soname)
			writeVersionlessELF(t, libssl, noVersion)
			cryptoRodata := noVersion
			if tt.cryptoRodata != "" {
				cryptoRodata = []byte(tt.cryptoRodata)
			}
			writeVersionlessELF(t, filepath.Join(dir, "libcrypto.so."+tt.soname), cryptoRodata)

			cfg := NewConfig()
			if err := cfg.getSslBpfFile(libssl, ""); err != nil {
				t.Fatalf("getSslBpfFile() error = %v", err)
			}
			if cfg.SslVersion != tt.wantVersion || cfg.SslBpfFile != tt.wantFile {
				t.Fatalf("got (version %q, file %q), want (version %q, file %q)",
					cfg.SslVersion, cfg.SslBpfFile, tt.wantVersion, tt.wantFile)
			}
		})
	}
}

// TestGetSslBpfFileOpenSSL4 runs only on hosts with OpenSSL 4 installed, e.g.
// Fedora, whose libssl.so.4 has no version string of its own.
func TestGetSslBpfFileOpenSSL4(t *testing.T) {
	path := ""
	for _, candidate := range []string{"/usr/lib64/libssl.so.4", "/usr/lib/x86_64-linux-gnu/libssl.so.4", "/usr/lib/aarch64-linux-gnu/libssl.so.4"} {
		if _, err := os.Stat(candidate); err == nil {
			path = candidate
			break
		}
	}
	if path == "" {
		t.Skip("no libssl.so.4 found")
	}

	cfg := NewConfig()
	if err := cfg.getSslBpfFile(path, ""); err != nil {
		t.Fatalf("getSslBpfFile(%q) error = %v", path, err)
	}
	if !strings.HasPrefix(cfg.SslVersion, "openssl 4.") {
		t.Fatalf("SslVersion = %q, want an openssl 4.x version", cfg.SslVersion)
	}
	if cfg.SslBpfFile != "openssl_3_5_0_kern.o" {
		t.Fatalf("SslBpfFile = %q, want openssl_3_5_0_kern.o", cfg.SslBpfFile)
	}
}

func TestDowngradeOpensslVersionPathFallback(t *testing.T) {
	tests := []struct {
		soPath, wantFile, wantVersion string
	}{
		{"/usr/lib64/libssl.so.4", "openssl_3_5_0_kern.o", LinuxDefaultFilename40},
		{"/usr/lib64/libssl.so.3", "openssl_3_0_0_kern.o", LinuxDefaultFilename30},
		{"/usr/lib64/libssl.so.1.1", "openssl_1_1_1j_kern.o", LinuxDefaultFilename111},
	}
	for _, tt := range tests {
		cfg := NewConfig()
		bpfFile, found := cfg.downgradeOpensslVersion("", tt.soPath)
		if found || bpfFile != tt.wantFile || cfg.SslVersion != tt.wantVersion {
			t.Errorf("%s: got (%q, %v, version %q), want (%q, false, version %q)",
				tt.soPath, bpfFile, found, cfg.SslVersion, tt.wantFile, tt.wantVersion)
		}
	}
}
