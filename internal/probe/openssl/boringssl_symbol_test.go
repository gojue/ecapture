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
	"github.com/ulikunitz/xz"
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

func TestBoringSSLKeylogSymbolSources(t *testing.T) {
	for _, tool := range []string{"cc", "objcopy"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("ELF fixture requires %s: %v", tool, err)
		}
	}
	dir := t.TempDir()
	library := filepath.Join(dir, "libfixture.so")
	source := filepath.Join(dir, "fixture.c")
	code := "__attribute__((visibility(\"hidden\"))) void fixture(void) __asm__(\"" + boringSSLKeylogSymbol + "\");\nvoid fixture(void) {}\n"
	require.NoError(t, os.WriteFile(source, []byte(code), 0600))
	run := func(tool string, args ...string) {
		t.Helper()
		out, err := exec.Command(tool, args...).CombinedOutput()
		require.NoError(t, err, "%s: %s", tool, out)
	}
	run("cc", "-shared", "-fPIC", "-g", source, "-o", library)
	original, err := elf.Open(library)
	require.NoError(t, err)
	symbols, err := original.Symbols()
	require.NoError(t, err)
	var want uint64
	for _, symbol := range symbols {
		if symbol.Name == boringSSLKeylogSymbol {
			want, err = executableFileOffset(original.Progs, symbol.Value)
			require.NoError(t, err)
		}
	}
	require.NoError(t, original.Close())
	require.NotZero(t, want)
	t.Run("ordinary symbols", func(t *testing.T) {
		got, err := findBoringSSLKeylogAddress(library)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})
	debugDir := filepath.Join(dir, ".debug")
	require.NoError(t, os.Mkdir(debugDir, 0700))
	debug := filepath.Join(debugDir, "fixture.debug")
	run("objcopy", "--only-keep-debug", library, debug)
	run("objcopy", "--strip-all", "--add-gnu-debuglink="+debug, library)
	t.Run("GNU debug link", func(t *testing.T) {
		got, err := findBoringSSLKeylogAddress(library)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})
	data, err := os.ReadFile(debug)
	require.NoError(t, err)
	compressed := filepath.Join(dir, "mini.xz")
	output, err := os.Create(compressed)
	require.NoError(t, err)
	writer, err := xz.NewWriter(output)
	require.NoError(t, err)
	_, err = writer.Write(data)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.NoError(t, output.Close())
	run("objcopy", "--add-section", ".gnu_debugdata="+compressed, library)
	t.Run("Android mini debug", func(t *testing.T) {
		got, err := findBoringSSLKeylogAddress(library)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})
	run("objcopy", "--remove-section", ".gnu_debugdata", library)
	require.NoError(t, os.WriteFile(debug, append(data, 0), 0600))
	t.Run("mismatched CRC", func(t *testing.T) {
		_, err := findBoringSSLKeylogAddress(library)
		require.Error(t, err)
	})
	require.NoError(t, os.Remove(debug))
	t.Run("missing companion", func(t *testing.T) {
		_, err := findBoringSSLKeylogAddress(library)
		require.Error(t, err)
	})
}
