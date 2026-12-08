// Copyright 2022 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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

package gnutls

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

func TestConfigImplementsCaptureModeConfiguration(t *testing.T) {
	var cfg domain.CaptureModeConfiguration = &Config{CaptureMode: handlers.ModeKeylog}
	if got := cfg.GetCaptureMode(); got != handlers.ModeKeylog {
		t.Fatalf("GetCaptureMode() = %q, want %q", got, handlers.ModeKeylog)
	}
}

func TestConfigTextRaw(t *testing.T) {
	for _, test := range []struct {
		name, mode, source string
		raw, wantErr       bool
	}{
		{"default parsed hook", "text", "hook", false, false},
		{"parsed pcapng", "text", "pcapng", false, false},
		{"raw pcapng", "text", "pcapng", true, false},
		{"normalized raw pcapng", "TEXT", " PCAPNG ", true, false},
		{"default text mode", "", "pcapng", true, false},
		{"reject hook", "text", "hook", true, true},
		{"raw default pcapng", "text", "", true, false},
		{"reject keylog", "keylog", "hook", true, true},
		{"reject pcapng", "pcapng", "hook", true, true},
		{"reject nontext source", "keylog", "pcapng", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.CaptureMode, cfg.TextSource, cfg.TextRaw = test.mode, test.source, test.raw
			cfg.Ifname = "lo"
			for attempt := 0; attempt < 2; attempt++ {
				err := cfg.validateCaptureMode()
				if (err != nil) != test.wantErr {
					t.Fatalf("validation %d error = %v, wantErr %v", attempt, err, test.wantErr)
				}
				if cfg.TextRaw != test.raw {
					t.Fatal("validation changed text_raw")
				}
			}
		})
	}
}

func TestConfig_IsSupportedVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    bool
	}{
		{
			name:    "GnuTLS 3.6",
			version: "3.6.16",
			want:    true,
		},
		{
			name:    "GnuTLS 3.7",
			version: "3.7.10",
			want:    true,
		},
		{
			name:    "GnuTLS 3.8",
			version: "3.8.0",
			want:    true,
		},
		{name: "GnuTLS 3.8.9", version: "3.8.9", want: true},
		{name: "GnuTLS 3.8.10", version: "3.8.10", want: true},
		{name: "GnuTLS 3.8.11", version: "3.8.11", want: true},
		{name: "GnuTLS 3.8.12", version: "3.8.12", want: true},
		{name: "GnuTLS 3.8.13", version: "3.8.13", want: true},
		{
			name:    "Unsupported version",
			version: "3.5.0",
			want:    false,
		},
		{
			name:    "Unsupported newer patch",
			version: "3.8.14",
			want:    false,
		},
		{
			name:    "Empty version",
			version: "",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.GnuVersion = tt.version
			if got := cfg.IsSupportedVersion(); got != tt.want {
				t.Errorf("IsSupportedVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConfig_GetBPFFileName(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{
			name:    "GnuTLS 3.6.12",
			version: "3.6.12",
			want:    "gnutls_3_6_12_kern.o",
		},
		{
			name:    "GnuTLS 3.6.16",
			version: "3.6.16",
			want:    "gnutls_3_6_13_kern.o",
		},
		{
			name:    "GnuTLS 3.7.10",
			version: "3.7.10",
			want:    "gnutls_3_7_7_kern.o",
		},
		{
			name:    "GnuTLS 3.8.0",
			version: "3.8.0",
			want:    "gnutls_3_7_7_kern.o",
		},
		{
			name:    "GnuTLS 3.8.4",
			version: "3.8.4",
			want:    "gnutls_3_8_4_kern.o",
		},
		{
			name:    "GnuTLS 3.8.9",
			version: "3.8.9",
			want:    "gnutls_3_8_7_kern.o",
		},
		{name: "GnuTLS 3.8.10", version: "3.8.10", want: "gnutls_3_8_10_kern.o"},
		{name: "GnuTLS 3.8.11", version: "3.8.11", want: "gnutls_3_8_11_kern.o"},
		{name: "GnuTLS 3.8.12", version: "3.8.12", want: "gnutls_3_8_11_kern.o"},
		{name: "GnuTLS 3.8.13", version: "3.8.13", want: "gnutls_3_8_11_kern.o"},
		{name: "Unsupported future version", version: "3.8.14", want: ""},
		{
			name:    "Unknown version",
			version: "3.5.0",
			want:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.GnuVersion = tt.version
			if got := cfg.GetBPFFileName(); got != tt.want {
				t.Errorf("GetBPFFileName() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConfig_Bytes(t *testing.T) {
	cfg := NewConfig()
	cfg.GnutlsPath = "/usr/lib/libgnutls.so.30"
	cfg.GnuVersion = "3.7.10"

	bytes := cfg.Bytes()
	if len(bytes) == 0 {
		t.Error("Bytes() returned empty result")
	}
}

func TestConfig_ValidateNetworkInterface(t *testing.T) {
	cfg := NewConfig()

	// Test with loopback interface (should exist on most systems)
	cfg.Ifname = "lo"
	err := cfg.validateNetworkInterface()
	if err != nil {
		t.Logf("validateNetworkInterface('lo') failed: %v (may not exist on this system)", err)
	} else {
		t.Log("validateNetworkInterface('lo') succeeded")
	}

	// Test with non-existent interface
	cfg.Ifname = "nonexistent-interface-12345"
	err = cfg.validateNetworkInterface()
	if err == nil {
		t.Error("validateNetworkInterface() should fail for non-existent interface")
	}

	// Test with empty interface name
	cfg.Ifname = ""
	err = cfg.validateNetworkInterface()
	if err != nil {
		t.Errorf("validateNetworkInterface() should not fail for empty interface: %v", err)
	}
}

func TestConfig_CheckTCSupport(t *testing.T) {
	cfg := NewConfig()

	// Test with loopback interface
	cfg.Ifname = "lo"
	err := cfg.checkTCSupport()
	if err != nil {
		t.Logf("checkTCSupport('lo') failed: %v (expected on non-Linux or restricted systems)", err)
	} else {
		t.Log("checkTCSupport('lo') succeeded")
	}

	// Test with non-existent interface
	cfg.Ifname = "nonexistent-interface-12345"
	err = cfg.checkTCSupport()
	if err == nil {
		t.Error("checkTCSupport() should fail for non-existent interface")
	}
}

func TestConfig_ValidateCaptureMode_Text(t *testing.T) {
	cfg := NewConfig()
	cfg.GnutlsPath = "/usr/lib/libgnutls.so.30"
	cfg.GnuVersion = "3.7.10"
	cfg.CaptureMode = handlers.ModeText
	cfg.Ifname = "lo"

	err := cfg.validateCaptureMode()
	if err != nil {
		t.Errorf("Text mode validation failed: %v", err)
		return
	}
}

func TestConfig_ValidateCaptureMode_Keylog(t *testing.T) {
	cfg := NewConfig()
	cfg.GnutlsPath = "/usr/lib/libgnutls.so.30"
	cfg.GnuVersion = "3.7.10"
	cfg.CaptureMode = handlers.ModeKeylog
	cfg.KeylogFile = "/tmp/test_keylog.log"

	err := cfg.validateCaptureMode()
	if err != nil {
		t.Errorf("Keylog mode validation failed: %v", err)
		return
	}

	// Repeated validation retains the explicit native artifact destination.
	if err = cfg.validateCaptureMode(); err != nil {
		t.Errorf("repeated validation should retain normalized destination: %v", err)
	}

	missingDestination := NewConfig()
	missingDestination.CaptureMode = handlers.ModeKeylog
	if err = missingDestination.validateCaptureMode(); err == nil {
		t.Error("keylog mode without keylogfile should fail")
	}
}

func TestConfig_ValidateCaptureMode_Pcap(t *testing.T) {
	cfg := NewConfig()
	cfg.GnutlsPath = "/usr/lib/libgnutls.so.30"
	cfg.GnuVersion = "3.7.10"
	cfg.CaptureMode = handlers.ModePcap
	cfg.PcapFile = "/tmp/test.pcapng"
	cfg.Ifname = "lo"

	err := cfg.validateCaptureMode()
	if err != nil {
		t.Logf("Pcap mode validation failed (expected on some systems): %v", err)
	}

	// Explicit invalid interfaces must not be silently replaced.
	cfg.Ifname = "nonexistent-interface-12345"
	err = cfg.validateCaptureMode()
	if err == nil {
		t.Error("validateCaptureMode() should fail for an explicit nonexistent interface")
	}

	// Repeated validation retains the explicit native artifact destination.
	cfg.Ifname = "lo"
	if err = cfg.validateCaptureMode(); err != nil {
		t.Errorf("repeated validation should retain normalized destination: %v", err)
	}

	missingPcapDestination := NewConfig()
	missingPcapDestination.CaptureMode = handlers.ModePcap
	missingPcapDestination.Ifname = "lo"
	if err = missingPcapDestination.validateCaptureMode(); err == nil {
		t.Error("pcap mode without pcapfile should fail")
	}
}

func TestConfigDecryptOptions(t *testing.T) {
	for _, test := range []struct {
		name    string
		options config.DecryptConfig
		wantErr bool
	}{
		{"DNS", config.DecryptConfig{TextProtocol: "dot"}, false},
		{"HTTP events with gzip", config.DecryptConfig{TextHTTPEvents: true, TextMaxDecodedBody: 1024}, false},
		{"STARTTLS raw", config.DecryptConfig{TextTLSUpgrade: "smtp", TextRaw: true}, false},
		{"DTLS", config.DecryptConfig{TextUDPProtocol: "dtls"}, false},
		{"unknown parser", config.DecryptConfig{TextProtocol: "unknown"}, true},
		{"raw HTTP events conflict", config.DecryptConfig{TextRaw: true, TextHTTPEvents: true}, true},
		{"raw parser conflict", config.DecryptConfig{TextRaw: true, TextProtocol: "redis"}, true},
		{"gzip requires events", config.DecryptConfig{TextMaxDecodedBody: 1024}, true},
		{"negative gzip limit", config.DecryptConfig{TextHTTPEvents: true, TextMaxDecodedBody: -1}, true},
		{"DTLS parser conflict", config.DecryptConfig{TextUDPProtocol: "dtls", TextProtocol: "doq"}, true},
		{"QUIC upgrade conflict", config.DecryptConfig{TextProtocol: "doq", TextTLSUpgrade: "smtp"}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.CaptureMode, cfg.TextSource, cfg.Ifname = "text", "pcapng", "lo"
			cfg.DecryptConfig = test.options
			for attempt := 0; attempt < 2; attempt++ {
				err := cfg.validateCaptureMode()
				if (err != nil) != test.wantErr {
					t.Fatalf("validation %d error = %v, wantErr %v", attempt, err, test.wantErr)
				}
				if cfg.DecryptConfig != test.options {
					t.Fatal("validation changed decryption options")
				}
			}
			cfg.TextSource = "hook"
			if err := cfg.validateCaptureMode(); err == nil {
				t.Fatal("decryption options accepted without pcapng text source")
			}
		})
	}
}

func TestConfigDefaultTextSource(t *testing.T) {
	for _, test := range []struct {
		name, mode, source, ifname, want string
		wantErr                          bool
	}{
		{"default text", "text", "", "lo", "pcapng", false},
		{"empty mode", "", "", "lo", "pcapng", false},
		{"normalized default", "TEXT", "  ", "lo", "pcapng", false},
		{"explicit missing interface", "text", "", "nonexistent-interface-12345", "pcapng", true},
		{"explicit hook without interface", "text", "hook", "", "hook", false},
		{"normalized hook", "text", " HOOK ", "", "hook", false},
		{"keylog default", "keylog", "", "", "hook", false},
		{"key alias default", "key", "", "", "hook", false},
		{"pcapng default", "pcapng", "", "lo", "hook", false},
		{"pcap alias default", "pcap", "", "lo", "hook", false},
		{"explicit pcapng requires text", "keylog", "pcapng", "", "pcapng", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.CaptureMode, cfg.TextSource, cfg.Ifname = test.mode, test.source, test.ifname
			cfg.KeylogFile = filepath.Join(t.TempDir(), "capture.keys")
			cfg.PcapFile = filepath.Join(t.TempDir(), "capture.pcapng")
			for attempt := 0; attempt < 2; attempt++ {
				err := cfg.validateCaptureMode()
				if (err != nil) != test.wantErr {
					t.Fatalf("validation %d error = %v, wantErr %v", attempt, err, test.wantErr)
				}
				if cfg.TextSource != test.want {
					t.Fatalf("text source = %q, want %q", cfg.TextSource, test.want)
				}
			}
		})
	}
}

func TestCaptureModeRequiresSeparateNativeFiles(t *testing.T) {
	for _, test := range []struct {
		name, mode, keylog, pcap string
		wantError                bool
	}{
		{"missing keylog", "keylog", "", "", true},
		{"missing pcapng", "pcapng", "", "", true},
		{"keylog terminal", "keylog", "stdout", "", true},
		{"pcapng remote", "pcapng", "", "tcp://127.0.0.1:9000", true},
		{"text optional keylog terminal", "text", "stdout", "", true},
		{"text optional pcapng remote", "text", "", "tcp://127.0.0.1:9000", true},
		{"text no artifacts", "text", "", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.CaptureMode, cfg.KeylogFile, cfg.PcapFile, cfg.Ifname = test.mode, test.keylog, test.pcap, "lo"
			for range 2 {
				if err := cfg.validateCaptureMode(); (err != nil) != test.wantError {
					t.Fatalf("validateCaptureMode error = %v, wantError %v", err, test.wantError)
				}
			}
		})
	}
	for _, mode := range []string{"keylog", "pcapng"} {
		cfg := NewConfig()
		cfg.CaptureMode, cfg.Ifname = mode, "lo"
		path := filepath.Join(t.TempDir(), "capture."+mode)
		if mode == "keylog" {
			cfg.KeylogFile = path
		} else {
			cfg.PcapFile = path
		}
		for range 2 {
			if err := cfg.validateCaptureMode(); err != nil {
				t.Fatal(err)
			}
			if cfg.GetEventCollectorAddr() != path {
				t.Fatal("native output did not use its explicit file")
			}
		}
	}
}

// TestGnuTLSBackportAssetsHaveSources keeps distribution backport entries
// synchronized with kern/gnutls_*_kern.c and variables.mk:TARGETS.
func TestGnuTLSBackportAssetsHaveSources(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	targets, err := os.ReadFile(filepath.Join(root, "variables.mk"))
	if err != nil {
		t.Fatalf("read variables.mk: %v", err)
	}
	for key, asset := range gnuTLSBackportAssets {
		release, tag, ok := strings.Cut(key, "@")
		if !ok || tag == "" {
			t.Errorf("backport key %q is not a <release>@<tag> string", key)
			continue
		}
		if _, ok := gnuTLSVersionAssets[release]; !ok {
			t.Errorf("backport key %q release %q is not an upstream table version", key, release)
		}
		name, ok := strings.CutSuffix(asset, "_kern.o")
		if !ok {
			t.Errorf("asset %q for %s does not end in _kern.o", asset, key)
			continue
		}
		if _, err := os.Stat(filepath.Join(root, "kern", name+"_kern.c")); err != nil {
			t.Errorf("asset %q for %s has no kern/%s_kern.c: %v", asset, key, name, err)
		}
		if !strings.Contains(string(targets), "TARGETS += kern/"+name+"\n") {
			t.Errorf("variables.mk has no \"TARGETS += kern/%s\" line for %s", name, key)
		}
	}
}

func TestAssetForVersionBackport(t *testing.T) {
	asset, ok := assetForVersion("3.8.9@el10")
	if !ok || asset != "gnutls_3_8_9_el10_kern.o" {
		t.Errorf("assetForVersion(%q) = (%q, %v), want (%q, true)", "3.8.9@el10", asset, ok, "gnutls_3_8_9_el10_kern.o")
	}
	// Upstream release keys still resolve through the release table.
	if asset, ok := assetForVersion("3.8.9"); !ok || asset != "gnutls_3_8_7_kern.o" {
		t.Errorf("assetForVersion(%q) = (%q, %v), want (%q, true)", "3.8.9", asset, ok, "gnutls_3_8_7_kern.o")
	}
	if _, ok := assetForVersion("3.8.9@fc42"); ok {
		t.Errorf("assetForVersion(%q) unexpectedly found", "3.8.9@fc42")
	}
}

func TestConfig_BackportAssetSelection(t *testing.T) {
	cfg := NewConfig()
	cfg.GnuVersion = "3.8.9"
	cfg.AssetVersion = "3.8.9@el10"
	if !cfg.IsSupportedVersion() {
		t.Errorf("IsSupportedVersion() = false for a distro backport match")
	}
	if got := cfg.GetBPFFileName(); got != "gnutls_3_8_9_el10_kern.o" {
		t.Errorf("GetBPFFileName() = %q, want %q", got, "gnutls_3_8_9_el10_kern.o")
	}
}

func TestDistroTagFromPackageVersion(t *testing.T) {
	tests := []struct {
		pkgVersion string
		want       string
	}{
		{"3.8.9-9.el10", "el10"},
		{"3.8.9-11.el10_0", "el10"},
		{"3.8.9-9.el10.x86_64", "el10"},
		{"3.8.9-3.fc42", ""},
		{"3.8.9-150600.21.3", ""},
		{"3.8.9-1.el10a", ""},
		{"3.8.9", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := distroTagFromPackageVersion(tt.pkgVersion); got != tt.want {
			t.Errorf("distroTagFromPackageVersion(%q) = %q, want %q", tt.pkgVersion, got, tt.want)
		}
	}
}

// buildNote encodes one ELF note record: namesz, descsz, type, then the
// 4-byte aligned name and descriptor. descPad adds NUL bytes inside descsz,
// as RPM does for the JSON payload.
func buildNote(order binary.ByteOrder, name string, noteType uint32, desc string, descPad int) []byte {
	nameBytes := append([]byte(name), 0)
	descBytes := append([]byte(desc), make([]byte, descPad)...)
	out := make([]byte, 12)
	order.PutUint32(out[0:4], uint32(len(nameBytes)))
	order.PutUint32(out[4:8], uint32(len(descBytes)))
	order.PutUint32(out[8:12], noteType)
	out = append(out, nameBytes...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	out = append(out, descBytes...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

func TestDistroTagFromPackageNote(t *testing.T) {
	const el10 = `{"type":"rpm","name":"gnutls","version":"3.8.9-9.el10","architecture":"x86_64","osCpe":"cpe:/o:redhat:enterprise_linux:10"}`
	le := binary.LittleEndian
	rpmNote := buildNote(le, fdoNoteOwner, fdoPackagingMetadataNoteType, el10, 3)
	otherNote := buildNote(le, "GNU", 3, "0123456789abcdef", 0)

	tests := []struct {
		name  string
		data  []byte
		order binary.ByteOrder
		want  string
	}{
		{"rpm el10 note", rpmNote, le, "el10"},
		{"rpm note after unrelated note", append(append([]byte{}, otherNote...), rpmNote...), le, "el10"},
		{"rpm note with trailing padding", append(append([]byte{}, rpmNote...), make([]byte, 8)...), le, "el10"},
		{"big-endian rpm note", buildNote(binary.BigEndian, fdoNoteOwner, fdoPackagingMetadataNoteType, el10, 0), binary.BigEndian, "el10"},
		{"fedora rpm note", buildNote(le, fdoNoteOwner, fdoPackagingMetadataNoteType, `{"type":"rpm","name":"gnutls","version":"3.8.9-3.fc42"}`, 0), le, ""},
		{"deb note", buildNote(le, fdoNoteOwner, fdoPackagingMetadataNoteType, `{"type":"deb","name":"libgnutls30","version":"3.8.9-1.el10"}`, 0), le, ""},
		{"wrong owner", buildNote(le, "FDX", fdoPackagingMetadataNoteType, el10, 0), le, ""},
		{"wrong type", buildNote(le, fdoNoteOwner, 1, el10, 0), le, ""},
		{"invalid json", buildNote(le, fdoNoteOwner, fdoPackagingMetadataNoteType, `{"type":"rpm",`, 0), le, ""},
		{"only unrelated note", otherNote, le, ""},
		{"empty", nil, le, ""},
		{"short header", rpmNote[:11], le, ""},
		{"truncated descriptor", rpmNote[:len(rpmNote)-8], le, ""},
		{"huge sizes", []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7e, 0x1a, 0xfe, 0xca}, le, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := distroTagFromPackageNote(tt.data, tt.order); got != tt.want {
				t.Errorf("distroTagFromPackageNote() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReadGnuTLSDistroTagNonELF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "libgnutls.so.30")
	if err := os.WriteFile(path, []byte("not an ELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readGnuTLSDistroTag(path); got != "" {
		t.Errorf("readGnuTLSDistroTag(non-ELF) = %q, want empty", got)
	}
	if got := readGnuTLSDistroTag(filepath.Join(t.TempDir(), "missing")); got != "" {
		t.Errorf("readGnuTLSDistroTag(missing) = %q, want empty", got)
	}
}

func TestValidateExplicitVersionSkipsBackport(t *testing.T) {
	dir := t.TempDir()
	lib := filepath.Join(dir, "libgnutls.so.30")
	if err := os.WriteFile(lib, []byte("not an ELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := NewConfig()
	cfg.GnutlsPath = lib
	cfg.GnuVersion = "3.8.9"
	cfg.CaptureMode = handlers.ModeKeylog
	cfg.KeylogFile = filepath.Join(dir, "capture.keylog")
	for i := 0; i < 2; i++ {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() #%d error: %v", i+1, err)
		}
		if cfg.AssetVersion != "3.8.9" || cfg.GetBPFFileName() != "gnutls_3_8_7_kern.o" {
			t.Fatalf("Validate() #%d: AssetVersion=%q asset=%q", i+1, cfg.AssetVersion, cfg.GetBPFFileName())
		}
	}
}
