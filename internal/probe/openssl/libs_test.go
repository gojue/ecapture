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
	"os"
	"path/filepath"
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
	for _, key := range []string{"openssl 4.0.0", "openssl 4.0.3", LinuxDefaultFilename40} {
		if got := sslVersionBpfMap[key]; got != "openssl_3_5_0_kern.o" {
			t.Errorf("%s maps to %q, want openssl_3_5_0_kern.o", key, got)
		}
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

func TestDowngradeOpensslVersionNumeric(t *testing.T) {
	tests := []struct {
		ver, soPath, want string
		wantFound         bool
	}{
		// Two-digit patch releases used to pick the lexicographically closest
		// key (3.2.1 / 3.3.1) instead of the closest lower version.
		{"openssl 3.2.10", "", "openssl_3_2_4_kern.o", true},
		{"openssl 3.3.10", "", "openssl_3_3_3_kern.o", true},
		{"openssl 3.4.10", "", "openssl_3_4_1_kern.o", true},
		{"openssl 3.0.23", "", "openssl_3_0_0_kern.o", true},
		{"openssl 3.0.13", "", "openssl_3_0_0_kern.o", true},
		{"openssl 3.7.0", "", "openssl_3_5_0_kern.o", true},
		{"openssl 1.1.1zz", "", "openssl_1_1_1j_kern.o", true},
		{"openssl 4.0.9", "", "openssl_3_5_0_kern.o", true},
		{"openssl 4.1.0", "/lib/libssl.so.4", "openssl_3_5_0_kern.o", true},
		{"openssl 0.9.8", "/lib/libssl.so.1.1", "openssl_1_1_1j_kern.o", false},
		{"boringssl_a_99", "/lib/libssl.so.3", "openssl_3_0_0_kern.o", false},
	}
	for _, tt := range tests {
		t.Run(tt.ver, func(t *testing.T) {
			c := &Config{}
			got, found := c.downgradeOpensslVersion(tt.ver, tt.soPath)
			if got != tt.want || found != tt.wantFound {
				t.Errorf("got (%q, %v), want (%q, %v)", got, found, tt.want, tt.wantFound)
			}
		})
	}
}

func TestParseOpenSSLVersion(t *testing.T) {
	tests := []struct {
		in   string
		want opensslVersion
		ok   bool
	}{
		{"openssl 1.1.1j", opensslVersion{1, 1, 1, "j"}, true},
		{"openssl 3.0.12", opensslVersion{3, 0, 12, ""}, true},
		{"OpenSSL 3.2.10", opensslVersion{3, 2, 10, ""}, true},
		{"openssl 1.1.1zz", opensslVersion{1, 1, 1, "zz"}, true},
		{"boringssl_a_13", opensslVersion{}, false},
		{"linux_default_3_0", opensslVersion{}, false},
		{"openssl 3.0", opensslVersion{}, false},
		{"openssl 3.x.1", opensslVersion{}, false},
		{"openssl 1a.1.1", opensslVersion{}, false},
		{"openssl 1.1.1J", opensslVersion{1, 1, 1, "j"}, true},
		{"openssl 1.1.1-dev", opensslVersion{}, false},
		{"", opensslVersion{}, false},
	}
	for _, tt := range tests {
		got, ok := parseOpenSSLVersion(tt.in)
		if ok != tt.ok || got != tt.want {
			t.Errorf("parseOpenSSLVersion(%q) = %+v,%v want %+v,%v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
	order := []string{"openssl 1.1.1", "openssl 1.1.1j", "openssl 1.1.1z", "openssl 1.1.1za", "openssl 3.2.4", "openssl 3.2.10", "openssl 4.0.0"}
	for i := 1; i < len(order); i++ {
		a, _ := parseOpenSSLVersion(order[i-1])
		b, _ := parseOpenSSLVersion(order[i])
		if !a.less(b) || b.less(a) {
			t.Errorf("want %s < %s", order[i-1], order[i])
		}
	}
}
