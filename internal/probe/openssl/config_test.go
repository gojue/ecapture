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

package openssl

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

func TestNewConfig(t *testing.T) {
	cfg := NewConfig()
	if cfg == nil {
		t.Fatal("NewConfig returned nil")
		return
	}
	if cfg.BaseConfig == nil {
		t.Error("BaseConfig not initialized")
	}
}

func TestConfig_IsSupportedVersion(t *testing.T) {
	tests := []struct {
		name       string
		sslVersion string
		want       bool
	}{
		{"OpenSSL 1.1.1", Version_1_1_1, true},
		{"OpenSSL 3.0", Version_3_0, true},
		{"OpenSSL 3.1", Version_3_1, true},
		{"Any non-empty version", "1.0.2", true},
		{"Empty version", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.SslVersion = tt.sslVersion
			if got := cfg.IsSupportedVersion(); got != tt.want {
				t.Errorf("IsSupportedVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConfig_GetBPFFileName(t *testing.T) {
	cfg := NewConfig()
	cfg.SslBpfFile = "openssl_test_kern.o"
	if got := cfg.GetBPFFileName(); got != "openssl_test_kern.o" {
		t.Errorf("GetBPFFileName() = %v, want openssl_test_kern.o", got)
	}
}

func TestConfig_AutoDetectBytecodeAndroid(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		androidVer string
		want       string
	}{
		{
			name:    "detected OpenSSL version",
			version: "openssl 1.1.1q",
			want:    "openssl_1_1_1j_kern.o",
		},
		{
			name:       "version not detected",
			androidVer: "16",
			want:       "boringssl_a_16_kern.o",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.AndroidVer = tt.androidVer
			if got := cfg.autoDetectBytecode(tt.version, "", true); got != tt.want {
				t.Errorf("autoDetectBytecode(%q, ..., true) = %q, want %q", tt.version, got, tt.want)
			}
			if tt.androidVer != "" {
				require.NoError(t, cfg.getSslBpfFile("", cfg.SslVersion))
				require.Equal(t, tt.want, cfg.SslBpfFile, "repeated detection must keep the Android version")
			}
		})
	}
}

func TestAndroidSystemLibCopy(t *testing.T) {
	dir := t.TempDir()
	cfg := NewConfig()
	cfg.TextSource = handlers.TextSourcePcapng
	cfg.OpensslPath = filepath.Join(dir, "conscrypt.so")
	require.NoError(t, os.WriteFile(cfg.OpensslPath, []byte("libssl"), 0600))
	require.False(t, cfg.useAndroidSystemLib(), "explicit library selection")
	cfg.androidSystemLib = filepath.Join(dir, "system.so")
	require.False(t, cfg.useAndroidSystemLib(), "missing system library")
	require.NoError(t, os.Link(cfg.OpensslPath, cfg.androidSystemLib))
	require.False(t, cfg.useAndroidSystemLib(), "same inode")

	cfg.androidSystemLib = filepath.Join(dir, "copy.so")
	require.NoError(t, os.WriteFile(cfg.androidSystemLib, []byte("other!"), 0600))
	require.False(t, cfg.useAndroidSystemLib(), "equal size but different library")
	require.NoError(t, os.WriteFile(cfg.androidSystemLib, []byte("libssl"), 0600))
	require.True(t, cfg.useAndroidSystemLib(), "identical copy on a separate inode")
	cfg.CaptureMode = handlers.ModePcapng
	require.False(t, cfg.useAndroidSystemLib(), "native pcapng retains its original scope")
}

func TestConfig_Bytes(t *testing.T) {
	cfg := NewConfig()
	cfg.OpensslPath = "/usr/lib/libssl.so.1.1"
	cfg.SslVersion = Version_1_1_1

	bytes := cfg.Bytes()
	if len(bytes) == 0 {
		t.Error("Bytes() returned empty")
	}
}

func TestConfig_DetectOpenSSL(t *testing.T) {
	cfg := NewConfig()

	// Test with explicit path (should work if the file exists)
	cfg.OpensslPath = "/usr/lib/x86_64-linux-gnu/libssl.so.1.1"
	if _, err := os.Stat(cfg.OpensslPath); err == nil {
		err := cfg.detectOpenSSL()
		if err != nil {
			t.Errorf("detectOpenSSL() with valid path failed: %v", err)
		}
	}

	// Test auto-detection (may or may not find a library depending on system)
	cfg2 := NewConfig()
	err := cfg2.detectOpenSSL()
	// We don't fail the test if detection fails, as it depends on the system
	if err == nil {
		t.Logf("Auto-detected OpenSSL at: %s", cfg2.OpensslPath)
	} else {
		t.Logf("OpenSSL auto-detection failed (expected on systems without OpenSSL): %v", err)
	}
}

func TestConfig_DetectVersion(t *testing.T) {
	cfg := NewConfig()

	// Test with a path that suggests version
	cfg.OpensslPath = "/usr/lib/libssl.so.1.1"
	err := cfg.detectOS()
	if err != nil {
		t.Logf("detectOS() failed (expected if file doesn't exist): %v", err)
	}

	// Test with version 3.0 path
	cfg2 := NewConfig()
	cfg2.OpensslPath = "/usr/lib/libssl.so.3"
	err = cfg2.detectOS()
	if err != nil {
		t.Logf("detectOS() for 3.x failed (expected if file doesn't exist): %v", err)
	}

	// Test BoringSSL detection
	cfg3 := NewConfig()
	cfg3.OpensslPath = "/usr/lib/libboringssl.so"
	err = cfg3.detectOS()
	if err == nil && !cfg3.IsAndroid && !cfg3.IsBoringSSL {
		t.Error("BoringSSL not detected correctly")
	}
}

func TestConfig_Validate(t *testing.T) {
	// This test will pass or fail depending on whether OpenSSL is installed
	cfg := NewConfig()
	err := cfg.Validate()

	if err != nil {
		t.Logf("Validate() failed (expected on systems without OpenSSL): %v", err)
		// Don't fail the test - just log it
	} else {
		t.Logf("Validate() succeeded - detected OpenSSL at: %s, version: %s",
			cfg.OpensslPath, cfg.SslVersion)

		// If validation succeeded, check that version was detected
		if cfg.SslVersion == "" {
			t.Error("Version not detected after successful validation")
		}
		if cfg.OpensslPath == "" {
			t.Error("OpenSSL path not set after successful validation")
		}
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

func TestConfig_ValidateCaptureMode_Pcap(t *testing.T) {
	cfg := NewConfig()
	cfg.OpensslPath = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
	cfg.SslVersion = Version_3_0

	// Test pcap mode validation with valid settings
	cfg.CaptureMode = handlers.ModePcap
	cfg.PcapFile = "/tmp/test.pcapng"
	cfg.Ifname = "lo"

	// Note: Full validation will depend on system state
	// We're mainly testing the validation logic exists
	err := cfg.validateCaptureMode()
	if err != nil {
		t.Logf("Pcap mode validation failed (expected on some systems): %v", err)
	}

	// An explicit invalid interface must not be silently replaced.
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

	missingDestination := NewConfig()
	missingDestination.CaptureMode = handlers.ModePcap
	missingDestination.Ifname = "lo"
	if err = missingDestination.validateCaptureMode(); err == nil {
		t.Error("pcap mode without pcapfile should fail")
	}
}

func TestNewConfig_CGroupPath(t *testing.T) {
	cfg := NewConfig()
	if cfg.CGroupPath != "" {
		t.Errorf("CGroupPath should be empty by default, got: %s", cfg.CGroupPath)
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

func TestConfig_CGroupPathInBytes(t *testing.T) {
	cfg := NewConfig()
	cfg.CGroupPath = "/sys/fs/cgroup"
	b := cfg.Bytes()
	if len(b) == 0 {
		t.Error("Bytes() returned empty when CGroupPath is set")
	}
	// Verify the CGroupPath is serialized (field name from BaseConfig json tag)
	if !strings.Contains(string(b), "cgroup_path") {
		t.Error("Bytes() should contain cgroup_path field")
	}
}

func TestConfig_ValidateCgroupPath_Empty(t *testing.T) {
	cfg := NewConfig()
	// Empty CGroupPath should not cause error
	cfg.CGroupPath = ""
	err := cfg.validateCgroupPath()
	if err != nil {
		t.Errorf("validateCgroupPath() should not fail for empty path, got: %v", err)
	}
}

func TestConfig_ValidateCgroupPath_DefaultPath(t *testing.T) {
	cfg := NewConfig()
	cfg.CGroupPath = "/sys/fs/cgroup"
	err := cfg.validateCgroupPath()
	// On most Linux systems with cgroup v2, /sys/fs/cgroup exists and is cgroup2
	if err != nil {
		t.Logf("validateCgroupPath('/sys/fs/cgroup') failed (may be expected in some environments): %v", err)
	} else {
		t.Logf("validateCgroupPath('/sys/fs/cgroup') succeeded, path: %s", cfg.CGroupPath)
	}
}

func TestConfig_ValidateCgroupPath_InvalidPath(t *testing.T) {
	cfg := NewConfig()
	cfg.CGroupPath = "/nonexistent/cgroup/path"
	err := cfg.validateCgroupPath()
	if err == nil {
		t.Error("validateCgroupPath() should fail for nonexistent path")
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

// findInterface returns the first interface whose up state and address count
// match, or "" when the host has none.
func findInterface(t *testing.T, up, withAddrs bool) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("cannot list interfaces: %v", err)
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp != 0) != up {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || (len(addrs) > 0) != withAddrs {
			continue
		}
		return iface.Name
	}
	return ""
}

// TC classifiers attach to the link, so an up interface without any IP
// address (bridge port, L2-only link) is a valid capture interface.
func TestConfig_ValidateNetworkInterfaceWithoutAddress(t *testing.T) {
	ifname := findInterface(t, true, false)
	if ifname == "" {
		t.Skip("no up interface without addresses (create one with: ip link add d0 type dummy; ip link set d0 addrgenmode none; ip link set d0 up)")
	}
	cfg := NewConfig()
	cfg.Ifname = ifname
	if err := cfg.validateNetworkInterface(); err != nil {
		t.Fatalf("validateNetworkInterface(%s) = %v, want nil", ifname, err)
	}
}

func TestConfig_ValidateNetworkInterfaceDown(t *testing.T) {
	ifname := findInterface(t, false, false)
	if ifname == "" {
		t.Skip("no down interface")
	}
	cfg := NewConfig()
	cfg.Ifname = ifname
	if err := cfg.validateNetworkInterface(); err == nil {
		t.Fatalf("validateNetworkInterface(%s) accepted a down interface", ifname)
	}
}
