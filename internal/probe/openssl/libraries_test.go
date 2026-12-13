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
	"context"
	"debug/elf"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	manager "github.com/gojue/ebpfmanager"
	"github.com/stretchr/testify/require"

	"github.com/gojue/ecapture/v2/assets"
	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
	"github.com/gojue/ecapture/v2/internal/probe/base"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

const (
	fixtureOpenSSL30  = "OpenSSL 3.0.2 15 Mar 2022"
	fixtureOpenSSL111 = "OpenSSL 1.1.1w 11 Sep 2023"
	fixtureOpenSSL102 = "OpenSSL 1.0.2u 20 Dec 2019"
	asset30           = "openssl_3_0_0_kern.o"
	asset111          = "openssl_1_1_1j_kern.o"
	asset102          = "openssl_1_0_2a_kern.o"
)

// buildLibraryFixture compiles a shared library at dir/name whose .rodata
// carries version (a string without an OpenSSL version when empty) and that defines BoringSSL's internal
// ssl_log_secret symbol when boring is set.
func buildLibraryFixture(t *testing.T, dir, name, version string, boring bool) string {
	t.Helper()
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skipf("ELF fixture requires cc: %v", err)
	}
	require.NoError(t, os.MkdirAll(dir, 0o755))
	if version == "" {
		// Keep a .rodata section without an OpenSSL version string.
		version = "BoringSSL fixture"
	}
	code := "void fixture_entry(void) {}\n" +
		"__attribute__((used)) const char fixture_version[] = \"" + version + "\";\n"
	if boring {
		code += "__attribute__((visibility(\"hidden\"))) void fixture_keylog(void) __asm__(\"" +
			boringSSLKeylogSymbol + "\");\nvoid fixture_keylog(void) {}\n"
	}
	source := filepath.Join(t.TempDir(), "fixture.c")
	require.NoError(t, os.WriteFile(source, []byte(code), 0o600))
	library := filepath.Join(dir, name)
	out, err := exec.Command("cc", "-shared", "-fPIC", source, "-o", library).CombinedOutput()
	require.NoError(t, err, "%s", out)
	return library
}

func newKeylogConfig(t *testing.T) *Config {
	t.Helper()
	cfg := NewConfig()
	cfg.CaptureMode = handlers.ModeKeylog
	cfg.KeylogFile = filepath.Join(t.TempDir(), "capture.keys")
	return cfg
}

func validateTwice(t *testing.T, cfg *Config) []byte {
	t.Helper()
	require.NoError(t, cfg.Validate())
	first := cfg.Bytes()
	require.NoError(t, cfg.Validate(), "second Validate")
	require.JSONEq(t, string(first), string(cfg.Bytes()), "Validate is not idempotent")
	return first
}

// A single library given through the list keeps the historical config shape.
func TestConfigValidateSingleLibraryKeepsLegacyShape(t *testing.T) {
	root := t.TempDir()
	lib30 := buildLibraryFixture(t, filepath.Join(root, "system"), "libssl.so.3", fixtureOpenSSL30, false)
	link := filepath.Join(root, "libssl-link.so.3")
	require.NoError(t, os.Symlink(lib30, link))

	legacy := newKeylogConfig(t)
	legacy.OpensslPath = lib30
	want := validateTwice(t, legacy)
	require.Equal(t, asset30, legacy.SslBpfFile)
	require.Equal(t, "openssl 3.0.2", legacy.SslVersion)

	for name, paths := range map[string][]string{
		"one list entry":         {lib30},
		"duplicate entries":      {lib30, lib30},
		"symlink to same file":   {lib30, link},
		"empty entries filtered": {"", lib30},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := newKeylogConfig(t)
			cfg.KeylogFile = legacy.KeylogFile
			cfg.OpensslPaths = paths
			got := validateTwice(t, cfg)
			require.JSONEq(t, string(want), string(got))
			require.Equal(t, lib30, cfg.OpensslPath)
			require.Nil(t, cfg.OpensslPaths)
			require.Nil(t, cfg.Libraries)
			require.NotContains(t, string(got), `"opensslpaths"`)
			require.NotContains(t, string(got), `"libraries"`)
		})
	}

	// An explicit --ssl_version keeps overriding a single library.
	cfg := newKeylogConfig(t)
	cfg.OpensslPaths = []string{lib30}
	cfg.SslVersion = "openssl 1.1.1j"
	validateTwice(t, cfg)
	require.Equal(t, "openssl 1.1.1j", cfg.SslVersion)
	require.Equal(t, asset111, cfg.SslBpfFile)
}

func libraryPaths(libs []LibraryInfo) []string {
	paths := make([]string, 0, len(libs))
	for _, lib := range libs {
		paths = append(paths, lib.Path)
	}
	return paths
}

func TestConfigValidateMultipleLibraries(t *testing.T) {
	root := t.TempDir()
	system := buildLibraryFixture(t, filepath.Join(root, "system"), "libssl.so.3", fixtureOpenSSL30, false)
	bundled := buildLibraryFixture(t, filepath.Join(root, "app"), "libssl.so.3", fixtureOpenSSL30, false)
	link := filepath.Join(root, "libssl-link.so.3")
	require.NoError(t, os.Symlink(bundled, link))

	cfg := newKeylogConfig(t)
	cfg.OpensslPath = system
	cfg.OpensslPaths = []string{bundled, system, link}
	validateTwice(t, cfg)

	// The same file is attached once, whichever path names it.
	require.Empty(t, cfg.OpensslPath)
	require.Equal(t, []string{system, bundled}, cfg.OpensslPaths)
	require.Equal(t, []string{system, bundled}, libraryPaths(cfg.Libraries))
	require.True(t, cfg.IsSupportedVersion())
	require.Empty(t, cfg.SslVersion)
	require.False(t, cfg.IsBoringSSL)
	require.Nil(t, cfg.MasterHookFuncs)

	// Every library resolves to the one object the probe loads.
	require.Equal(t, asset30, cfg.GetBPFFileName())
	for _, lib := range cfg.Libraries {
		require.Equal(t, "openssl 3.0.2", lib.SslVersion)
		require.Equal(t, asset30, lib.SslBpfFile)
		require.False(t, lib.IsBoringSSL)
		require.Equal(t, masterKeyHookFuncs, lib.MasterHookFuncs)
	}

	// A config replayed through its JSON form (HTTP config API) validates to
	// the same result.
	replay := NewConfig()
	require.NoError(t, json.Unmarshal(cfg.Bytes(), replay))
	require.NoError(t, replay.Validate())
	require.JSONEq(t, string(cfg.Bytes()), string(replay.Bytes()))
}

func TestConfigValidateMultipleLibrariesErrors(t *testing.T) {
	root := t.TempDir()
	system := buildLibraryFixture(t, filepath.Join(root, "system"), "libssl.so.3", fixtureOpenSSL30, false)
	other := buildLibraryFixture(t, filepath.Join(root, "other"), "libssl.so.3", fixtureOpenSSL30, false)
	bundled := buildLibraryFixture(t, filepath.Join(root, "app"), "libssl.so.1.1", fixtureOpenSSL111, false)
	// The BoringSSL fixture has no version string, so on Linux it falls back
	// to the default OpenSSL 1.1.1 object, the one bundled resolves to.
	boring := buildLibraryFixture(t, filepath.Join(root, "boringssl"), "libssl.so", "", true)

	for _, tc := range []struct {
		name       string
		paths      []string
		sslVersion string
		want       []string
	}{
		{"missing library", []string{system, filepath.Join(root, "missing", "libssl.so.3")}, "",
			[]string{"openssl path not found"}},
		{"ssl_version with several libraries", []string{system, other}, "openssl 3.0.2",
			[]string{"--ssl_version"}},
		{"different eBPF objects", []string{system, other, bundled}, "",
			[]string{"different eBPF objects",
				system + " (openssl 3.0.2) -> " + asset30,
				other + " (openssl 3.0.2) -> " + asset30,
				bundled + " (openssl 1.1.1w) -> " + asset111}},
		{"BoringSSL on a default OpenSSL object", []string{bundled, boring}, "",
			[]string{boring + " is detected as BoringSSL", "OpenSSL eBPF object " + asset111}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newKeylogConfig(t)
			cfg.OpensslPaths = tc.paths
			cfg.SslVersion = tc.sslVersion
			err := cfg.Validate()
			require.Error(t, err)
			for _, want := range tc.want {
				require.Contains(t, err.Error(), want)
			}
			// A rejected set leaves no detection result to start from.
			require.Nil(t, cfg.Libraries)
			require.Empty(t, cfg.SslBpfFile)
		})
	}
}

// Text, pcapng-based text and native pcapng accept several libraries.
func TestConfigValidateMultipleLibrariesPacketCapture(t *testing.T) {
	root := t.TempDir()
	system := buildLibraryFixture(t, filepath.Join(root, "system"), "libssl.so.3", fixtureOpenSSL30, false)
	bundled := buildLibraryFixture(t, filepath.Join(root, "app"), "libssl.so.3", fixtureOpenSSL30, false)
	for _, tc := range []struct{ name, mode, source string }{
		{"pcapng mode", handlers.ModePcapng, ""},
		{"text with pcapng source", handlers.ModeText, handlers.TextSourcePcapng},
		{"text with hook source", handlers.ModeText, handlers.TextSourceHook},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.CaptureMode, cfg.TextSource, cfg.Ifname = tc.mode, tc.source, "lo"
			cfg.PcapFile = filepath.Join(t.TempDir(), "capture.pcapng")
			cfg.OpensslPaths = []string{system, bundled}
			validateTwice(t, cfg)
			require.Len(t, cfg.Libraries, 2)
		})
	}
}

// OpenSSL 1.0.x has no SSL_in_before, so its hook list uses SSL_state. That
// adjustment must stay with the library it was made for.
func TestMasterHookFuncsAreNotShared(t *testing.T) {
	root := t.TempDir()
	legacyA := buildLibraryFixture(t, filepath.Join(root, "a"), "libssl.so.1.0.0", fixtureOpenSSL102, false)
	legacyB := buildLibraryFixture(t, filepath.Join(root, "b"), "libssl.so.1.0.0", fixtureOpenSSL102, false)
	modern := buildLibraryFixture(t, filepath.Join(root, "modern"), "libssl.so.3", fixtureOpenSSL30, false)
	defaults := slices.Clone(masterKeyHookFuncs)
	require.Contains(t, defaults, MasterKeyHookFuncSSLBefore)
	require.NotContains(t, defaults, MasterKeyHookFuncSSLState)

	// Single library.
	single := newKeylogConfig(t)
	single.OpensslPath = legacyA
	require.NoError(t, single.Validate())
	require.Equal(t, asset102, single.SslBpfFile)
	require.Contains(t, single.MasterHookFuncs, MasterKeyHookFuncSSLState)
	require.NotContains(t, single.MasterHookFuncs, MasterKeyHookFuncSSLBefore)
	require.Equal(t, defaults, masterKeyHookFuncs, "an OpenSSL 1.0.x library changed the default hook list")

	// Several libraries: each owns its list.
	several := newKeylogConfig(t)
	several.OpensslPaths = []string{legacyA, legacyB}
	require.NoError(t, several.Validate())
	require.Len(t, several.Libraries, 2)
	for _, lib := range several.Libraries {
		require.Contains(t, lib.MasterHookFuncs, MasterKeyHookFuncSSLState)
		require.NotContains(t, lib.MasterHookFuncs, MasterKeyHookFuncSSLBefore)
	}
	want := slices.Clone(several.Libraries[1].MasterHookFuncs)
	several.Libraries[0].MasterHookFuncs[0] = "edited"
	require.Equal(t, want, several.Libraries[1].MasterHookFuncs, "libraries share one hook list")
	require.Equal(t, defaults, masterKeyHookFuncs, "an OpenSSL 1.0.x library changed the default hook list")

	// A library detected after the 1.0.x ones still gets the default hooks.
	after := newKeylogConfig(t)
	after.OpensslPath = modern
	require.NoError(t, after.Validate())
	require.Equal(t, defaults, after.MasterHookFuncs)
	lib, err := after.detectLibrary(modern)
	require.NoError(t, err)
	require.Equal(t, defaults, lib.MasterHookFuncs)
}

// newSetupProbe returns a probe ready for setupManager, without loading any
// bytecode.
func newSetupProbe(t *testing.T, cfg *Config) *Probe {
	t.Helper()
	probe, err := NewProbe()
	require.NoError(t, err)
	// The pcapng text source needs a destination: keep the default text output.
	suppress := !handlers.IsPcapngText(cfg.CaptureMode, cfg.TextSource)
	cfg.SetRuntimeOutput(&outputpipeline.RuntimeDependencies{SuppressDefaultText: suppress})
	// BaseProbe.Initialize validates the configuration, which would stat the
	// fixture paths; the probe-level Initialize only adds the config.
	require.NoError(t, probe.BaseProbe.Initialize(context.Background(), cfg.BaseConfig))
	probe.config = cfg
	t.Cleanup(func() { _ = probe.Close() })
	return probe
}

// probeLayout lists the maps of a manager and its probes as
// "<UID>|<EbpfFuncName>|<attach target>|<binary>", in manager order.
func probeLayout(mgr *manager.Manager) (maps, probes []string) {
	for _, m := range mgr.Maps {
		maps = append(maps, m.Name)
	}
	for _, p := range mgr.Probes {
		target := p.AttachToFuncName
		if p.Ifname != "" {
			target = p.Ifname
		}
		probes = append(probes, p.UID+"|"+p.EbpfFuncName+"|"+target+"|"+p.BinaryPath)
	}
	return maps, probes
}

const (
	setupSystemPath  = "/sys/libssl.so.3"
	setupBundledPath = "/app/libssl.so.3"
)

func setupConfig(mode, source string, t *testing.T) *Config {
	cfg := NewConfig()
	cfg.CaptureMode, cfg.TextSource, cfg.Ifname = mode, source, "lo"
	cfg.KeylogFile = filepath.Join(t.TempDir(), "capture.keys")
	cfg.PcapFile = filepath.Join(t.TempDir(), "capture.pcapng")
	cfg.EventCollectorAddr = cfg.KeylogFile
	if mode == handlers.ModePcapng {
		cfg.EventCollectorAddr = cfg.PcapFile
	}
	cfg.OpensslPath, cfg.SslVersion, cfg.SslBpfFile = setupSystemPath, "openssl 3.0.2", asset30
	cfg.MasterHookFuncs = masterKeyHookFuncs
	return cfg
}

func multiLibraryConfig(mode, source string, t *testing.T) *Config {
	cfg := setupConfig(mode, source, t)
	cfg.OpensslPath, cfg.SslVersion, cfg.MasterHookFuncs = "", "", nil
	cfg.OpensslPaths = []string{setupSystemPath, setupBundledPath}
	for _, path := range cfg.OpensslPaths {
		cfg.Libraries = append(cfg.Libraries, LibraryInfo{
			Path: path, SslVersion: "openssl 3.0.2", SslBpfFile: asset30, MasterHookFuncs: masterKeyHookFuncs,
		})
	}
	return cfg
}

var setupModes = []struct{ name, mode, source string }{
	{"text hook", handlers.ModeText, handlers.TextSourceHook},
	{"keylog", handlers.ModeKeylog, ""},
	{"pcapng", handlers.ModePcapng, ""},
	{"text pcapng source", handlers.ModeText, handlers.TextSourcePcapng},
}

// Several libraries share the single manager of the probe: every library gets
// the probes a single library gets, and everything that does not belong to a
// library (maps, connection tracking, packet capture) is set up exactly as
// for one library.
func TestSetupManagerMultipleLibraries(t *testing.T) {
	for _, tc := range setupModes {
		t.Run(tc.name, func(t *testing.T) {
			single := newSetupProbe(t, setupConfig(tc.mode, tc.source, t))
			require.NoError(t, single.setupManager())
			singleMaps, singleProbes := probeLayout(single.bpfManager)

			probe := newSetupProbe(t, multiLibraryConfig(tc.mode, tc.source, t))
			require.NoError(t, probe.setupManager())
			maps, probes := probeLayout(probe.bpfManager)
			require.Equal(t, singleMaps, maps)

			// The manager identifies a probe by UID and program name.
			seen := map[string]bool{}
			for _, p := range probe.bpfManager.Probes {
				id := p.UID + "|" + p.EbpfFuncName
				require.False(t, seen[id], "duplicate probe identity %s", id)
				seen[id] = true
			}

			var first, second, shared, singleShared, singleLibrary []string
			for _, p := range singleProbes {
				if strings.HasSuffix(p, "|"+setupSystemPath) {
					singleLibrary = append(singleLibrary, p)
				} else {
					singleShared = append(singleShared, p)
				}
			}
			for _, p := range probes {
				switch {
				case strings.HasSuffix(p, "|"+setupSystemPath):
					first = append(first, p)
				case strings.HasSuffix(p, "|"+setupBundledPath):
					// Reduce the probe to the form it has for the first library.
					fields := strings.Split(strings.TrimSuffix(p, setupBundledPath)+setupSystemPath, "|")
					fields[0] = strings.TrimSuffix(fields[0], "_lib1")
					if fields[0] == fields[1] {
						fields[0] = ""
					}
					second = append(second, strings.Join(fields, "|"))
				default:
					shared = append(shared, p)
				}
			}
			require.NotEmpty(t, singleLibrary)
			require.Equal(t, singleLibrary, first, "first library differs from a single library")
			require.Equal(t, singleLibrary, second, "second library lacks probes of a single library")
			require.ElementsMatch(t, singleShared, shared, "library-independent probes are not attached exactly once")
		})
	}
}

// A single library keeps the historical layout, probe order and probe UIDs.
func TestSetupManagerSingleLibraryLayout(t *testing.T) {
	const path = setupSystemPath
	connect := []string{
		"kprobe_sys_connect|probe_connect|__sys_connect|",
		"kprobe_sys_inet_stream_connect|probe_inet_stream_connect|inet_stream_connect|",
		"kretprobe_sys_connect|retprobe_connect|__sys_connect|",
		"kprobe_sys_accept4|probe_connect|__sys_accept4|",
		"kprobe_inet_accept|probe_inet_accept|inet_accept|",
		"kretprobe_sys_accept4|retprobe_accept4|__sys_accept4|",
		"kprobe_tcp_v4_destroy_sock|probe_tcp_v4_destroy_sock|tcp_v4_destroy_sock|",
	}
	data := []string{
		"|probe_entry_SSL_write|SSL_write|" + path,
		"|probe_ret_SSL_write|SSL_write|" + path,
		"|probe_entry_SSL_read|SSL_read|" + path,
		"|probe_ret_SSL_read|SSL_read|" + path,
	}
	setFd := []string{
		"uprobe_ssl_set_fd|probe_SSL_set_fd|SSL_set_fd|" + path,
		"uprobe_ssl_set_rfd|probe_SSL_set_fd|SSL_set_rfd|" + path,
		"uprobe_ssl_set_wfd|probe_SSL_set_fd|SSL_set_wfd|" + path,
	}
	var masterKey []string
	for _, fn := range masterKeyHookFuncs {
		masterKey = append(masterKey, "uprobe_smk_"+fn+"|probe_ssl_master_key|"+fn+"|"+path)
	}
	packet := []string{
		"|" + base.TcFuncNameIngress + "|lo|",
		"|" + base.TcFuncNameEgress + "|lo|",
		"|tcp_sendmsg|tcp_sendmsg|",
		"|udp_sendmsg|udp_sendmsg|",
		"|trace_udp_send_skb|udp_send_skb|",
		"|trace_udp_v6_send_skb|udp_v6_send_skb|",
	}
	packetMaps := []string{"mastersecret_events", "skb_events", "skb_data_buffer_heap", "network_map"}
	for _, tc := range []struct {
		name, mode, source string
		maps               []string
		probes             [][]string
	}{
		{"text hook", handlers.ModeText, handlers.TextSourceHook,
			[]string{"tls_events", "connect_events"}, [][]string{data, connect, setFd}},
		{"keylog", handlers.ModeKeylog, "",
			[]string{"mastersecret_events"}, [][]string{masterKey}},
		{"pcapng", handlers.ModePcapng, "", packetMaps, [][]string{packet, masterKey}},
		{"text pcapng source", handlers.ModeText, handlers.TextSourcePcapng, packetMaps, [][]string{packet, masterKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := newSetupProbe(t, setupConfig(tc.mode, tc.source, t))
			require.NoError(t, probe.setupManager())
			maps, probes := probeLayout(probe.bpfManager)
			require.Equal(t, tc.maps, maps)
			require.Equal(t, slices.Concat(tc.probes...), probes)
		})
	}
}

// Two BoringSSL libraries that share an object keep their own ssl_log_secret
// address; one without it falls back to SSL_do_handshake and adds its map once.
func TestSetupManagerBoringSSLLibraries(t *testing.T) {
	const object = "boringssl_a_14_kern.o"
	cfg := multiLibraryConfig(handlers.ModeKeylog, "", t)
	cfg.SslBpfFile = object
	for i := range cfg.Libraries {
		cfg.Libraries[i].IsBoringSSL = true
		cfg.Libraries[i].SslBpfFile = object
		cfg.Libraries[i].MasterHookFuncs = []string{MasterKeyHookFuncBoringSSL}
	}
	cfg.Libraries[0].BoringSSLKeylogAddr = 0x1000
	cfg.Libraries = append(cfg.Libraries, cfg.Libraries[1], cfg.Libraries[1])
	cfg.Libraries[1].BoringSSLKeylogAddr = 0x2000
	cfg.Libraries[2].Path, cfg.Libraries[3].Path = "/c/libssl.so", "/d/libssl.so"

	probe := newSetupProbe(t, cfg)
	require.NoError(t, probe.setupManager())
	maps, probes := probeLayout(probe.bpfManager)
	require.Equal(t, []string{"mastersecret_events", "bssl_do_handshake_map"}, maps)
	require.Equal(t, []string{
		"uprobe_bssl_keylog|uprobe_bssl_keylog|ssl_log_secret|" + setupSystemPath,
		"uprobe_bssl_keylog_lib1|uprobe_bssl_keylog|ssl_log_secret|" + setupBundledPath,
		"uprobe_bssl_hs_SSL_do_handshake_lib2|uprobe_bssl_do_handshake|SSL_do_handshake|/c/libssl.so",
		"uretprobe_bssl_hs_SSL_do_handshake_lib2|uretprobe_bssl_do_handshake|SSL_do_handshake|/c/libssl.so",
		"uprobe_bssl_hs_SSL_do_handshake_lib3|uprobe_bssl_do_handshake|SSL_do_handshake|/d/libssl.so",
		"uretprobe_bssl_hs_SSL_do_handshake_lib3|uretprobe_bssl_do_handshake|SSL_do_handshake|/d/libssl.so",
	}, probes)
	require.Equal(t, uint64(0x1000), probe.bpfManager.Probes[0].UAddress)
	require.Equal(t, uint64(0x2000), probe.bpfManager.Probes[1].UAddress)
}

// Validation tells a BoringSSL object from an OpenSSL one by its name. Check
// that against the programs the generated objects really contain.
func TestOnlyBoringSSLObjectsHaveBoringSSLPrograms(t *testing.T) {
	checked := 0
	for _, name := range assets.AssetNames() {
		file := filepath.Base(name)
		if !strings.HasPrefix(file, "openssl_") && !strings.HasPrefix(file, "boringssl_") {
			continue
		}
		bytecode, err := assets.Asset(name)
		require.NoError(t, err)
		object, err := elf.NewFile(bytes.NewReader(bytecode))
		require.NoError(t, err, name)
		symbols, err := object.Symbols()
		require.NoError(t, err, name)
		programs := map[string]bool{}
		for _, symbol := range symbols {
			programs[symbol.Name] = true
		}
		boring := strings.Contains(file, "boringssl")
		for _, program := range []string{"uprobe_bssl_keylog", "uprobe_bssl_do_handshake", "uretprobe_bssl_do_handshake"} {
			require.Equal(t, boring, programs[program], "%s: program %s", name, program)
		}
		checked++
	}
	if checked == 0 {
		t.Skip("requires generated bytecode and the ebpfassets build tag")
	}
}
