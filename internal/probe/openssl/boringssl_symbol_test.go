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
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExecutableFileOffset(t *testing.T) {
	programs := []*elf.Prog{
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R, Off: 0x1000, Vaddr: 0x2000, Memsz: 0x100}},
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_X, Off: 0x4000, Vaddr: 0x8000, Memsz: 0x1000}},
	}

	offset, err := executableFileOffset(programs, 0x8123)
	require.NoError(t, err)
	require.Equal(t, uint64(0x4123), offset)
}

func TestExecutableFileOffsetRejectsNonExecutableAddress(t *testing.T) {
	programs := []*elf.Prog{
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R, Off: 0x1000, Vaddr: 0x2000, Memsz: 0x100}},
	}

	_, err := executableFileOffset(programs, 0x2020)
	require.Error(t, err)
}

func TestFindBoringSSLKeylogAddressFromSymbolTable(t *testing.T) {
	for _, tool := range []string{"cc", "objcopy"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("ELF fixture requires %s: %v", tool, err)
		}
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "fixture.c")
	library := filepath.Join(dir, "libfixture.so")
	code := "__attribute__((visibility(\"hidden\"))) void fixture(void) __asm__(\"" +
		boringSSLKeylogSymbol + "\");\nvoid fixture(void) {}\n"
	require.NoError(t, os.WriteFile(source, []byte(code), 0600))
	out, err := exec.Command("cc", "-shared", "-fPIC", source, "-o", library).CombinedOutput()
	require.NoError(t, err, "%s", out)

	lib, err := elf.Open(library)
	require.NoError(t, err)
	symbols, err := lib.Symbols()
	require.NoError(t, err)
	var want uint64
	for _, symbol := range symbols {
		if symbol.Name == boringSSLKeylogSymbol {
			want, err = executableFileOffset(lib.Progs, symbol.Value)
			require.NoError(t, err)
		}
	}
	require.NoError(t, lib.Close())
	require.NotZero(t, want)

	got, err := findBoringSSLKeylogAddress(library)
	require.NoError(t, err)
	require.Equal(t, want, got)

	// A stripped library without .gnu_debugdata keeps the handshake fallback.
	out, err = exec.Command("objcopy", "--strip-all", library).CombinedOutput()
	require.NoError(t, err, "%s", out)
	_, err = findBoringSSLKeylogAddress(library)
	require.Error(t, err)
}
