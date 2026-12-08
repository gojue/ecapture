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
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
	"github.com/gojue/ecapture/v2/internal/probe/base"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

const (
	fixtureOpenSSL30  = "OpenSSL 3.0.2 15 Mar 2022"
	fixtureOpenSSL111 = "OpenSSL 1.1.1w 11 Sep 2023"
	asset30           = "openssl_3_0_0_kern.o"
	asset111          = "openssl_1_1_1j_kern.o"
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

func TestGroupLibrariesByAsset(t *testing.T) {
	groups := groupLibrariesByAsset([]LibraryInfo{
		{Path: "/a/libssl.so.3", SslBpfFile: asset30},
		{Path: "/b/libssl.so.1.1", SslBpfFile: asset111},
		{Path: "/c/libssl.so.3", SslBpfFile: asset30},
		{Path: "/d/libssl.so", SslBpfFile: ""},
	})
	require.Len(t, groups, 2)
	require.Equal(t, asset30, groups[0].asset)
	require.Equal(t, []string{"/a/libssl.so.3", "/c/libssl.so.3"}, libraryPaths(groups[0].libraries))
	require.Equal(t, asset111, groups[1].asset)
	require.Equal(t, []string{"/b/libssl.so.1.1"}, libraryPaths(groups[1].libraries))
}

func libraryPaths(libs []LibraryInfo) []string {
	paths := make([]string, 0, len(libs))
	for _, lib := range libs {
		paths = append(paths, lib.Path)
	}
	return paths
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

func TestConfigValidateMultipleLibraries(t *testing.T) {
	root := t.TempDir()
	system := buildLibraryFixture(t, filepath.Join(root, "system"), "libssl.so.3", fixtureOpenSSL30, false)
	bundled := buildLibraryFixture(t, filepath.Join(root, "app"), "libssl.so.1.1", fixtureOpenSSL111, false)
	sameAsset := buildLibraryFixture(t, filepath.Join(root, "other"), "libssl.so.3", fixtureOpenSSL30, false)
	boring := buildLibraryFixture(t, filepath.Join(root, "boringssl"), "libssl.so", "", true)

	cfg := newKeylogConfig(t)
	cfg.OpensslPath = system
	cfg.OpensslPaths = []string{bundled, system, sameAsset, boring}
	validateTwice(t, cfg)

	require.Empty(t, cfg.OpensslPath)
	require.Equal(t, []string{system, bundled, sameAsset, boring}, cfg.OpensslPaths)
	require.True(t, cfg.IsSupportedVersion())
	require.Empty(t, cfg.SslVersion)
	require.Empty(t, cfg.SslBpfFile)
	require.Len(t, cfg.Libraries, 4)

	byPath := map[string]LibraryInfo{}
	for _, lib := range cfg.Libraries {
		byPath[lib.Path] = lib
	}
	require.Equal(t, "openssl 3.0.2", byPath[system].SslVersion)
	require.Equal(t, asset30, byPath[system].SslBpfFile)
	require.Equal(t, "openssl 1.1.1w", byPath[bundled].SslVersion)
	require.Equal(t, asset111, byPath[bundled].SslBpfFile)
	require.Equal(t, asset30, byPath[sameAsset].SslBpfFile)
	require.False(t, byPath[system].IsBoringSSL)

	// Path-based BoringSSL detection and the ssl_log_secret lookup run per
	// library, as they do for a single library.
	require.True(t, byPath[boring].IsBoringSSL)
	require.NotZero(t, byPath[boring].BoringSSLKeylogAddr)
	require.Zero(t, byPath[system].BoringSSLKeylogAddr)

	groups := groupLibrariesByAsset(cfg.libraries())
	require.Equal(t, asset30, groups[0].asset)
	require.Equal(t, []string{system, sameAsset}, libraryPaths(groups[0].libraries))
	// The BoringSSL fixture has no version string, so it gets the platform
	// default asset (OpenSSL 1.1.1 on Linux, a BoringSSL asset on Android).
	var rest []string
	for _, group := range groups[1:] {
		for _, lib := range group.libraries {
			require.Equal(t, group.asset, lib.SslBpfFile)
			rest = append(rest, lib.Path)
		}
	}
	require.ElementsMatch(t, []string{bundled, boring}, rest)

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
	bundled := buildLibraryFixture(t, filepath.Join(root, "app"), "libssl.so.1.1", fixtureOpenSSL111, false)

	t.Run("missing library", func(t *testing.T) {
		cfg := newKeylogConfig(t)
		cfg.OpensslPaths = []string{system, filepath.Join(root, "missing", "libssl.so.3")}
		err := cfg.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "openssl path not found")
	})
	t.Run("ssl_version with several libraries", func(t *testing.T) {
		cfg := newKeylogConfig(t)
		cfg.OpensslPaths = []string{system, bundled}
		cfg.SslVersion = "openssl 3.0.2"
		err := cfg.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "--ssl_version")
	})
}

// Packet capture accepts several libraries: one TC capture serves the master
// secrets of all of them.
func TestConfigValidateMultipleLibrariesPacketCapture(t *testing.T) {
	root := t.TempDir()
	system := buildLibraryFixture(t, filepath.Join(root, "system"), "libssl.so.3", fixtureOpenSSL30, false)
	bundled := buildLibraryFixture(t, filepath.Join(root, "app"), "libssl.so.1.1", fixtureOpenSSL111, false)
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

type managerLayout struct {
	asset    string
	packets  bool
	maps     []string
	probes   []string // "<UID>|<EbpfFuncName>|<attach target>"
	binaries []string
}

func layoutOf(probe *Probe) []managerLayout {
	var layouts []managerLayout
	for _, lm := range probe.managers {
		layout := managerLayout{asset: lm.asset, packets: lm.capturesPackets}
		binaries := map[string]bool{}
		for _, m := range lm.mgr.Maps {
			layout.maps = append(layout.maps, m.Name)
		}
		for _, p := range lm.mgr.Probes {
			target := p.AttachToFuncName
			if p.Ifname != "" {
				target = p.Ifname
			}
			layout.probes = append(layout.probes, p.UID+"|"+p.EbpfFuncName+"|"+target)
			if p.BinaryPath != "" {
				binaries[p.BinaryPath] = true
			}
		}
		for binary := range binaries {
			layout.binaries = append(layout.binaries, binary)
		}
		sort.Strings(layout.maps)
		sort.Strings(layout.probes)
		sort.Strings(layout.binaries)
		layouts = append(layouts, layout)
	}
	return layouts
}

func requireUniqueProbeIDs(t *testing.T, probe *Probe) {
	t.Helper()
	for _, lm := range probe.managers {
		seen := map[string]bool{}
		for _, p := range lm.mgr.Probes {
			id := p.UID + "|" + p.EbpfFuncName
			require.False(t, seen[id], "duplicate probe identity %s in manager %s", id, lm.asset)
			seen[id] = true
		}
	}
}

func multiLibraryConfig(mode, source string, t *testing.T) *Config {
	cfg := NewConfig()
	cfg.CaptureMode, cfg.TextSource, cfg.Ifname = mode, source, "lo"
	cfg.KeylogFile = filepath.Join(t.TempDir(), "capture.keys")
	cfg.PcapFile = filepath.Join(t.TempDir(), "capture.pcapng")
	cfg.EventCollectorAddr = cfg.KeylogFile
	if mode == handlers.ModePcapng {
		cfg.EventCollectorAddr = cfg.PcapFile
	}
	cfg.OpensslPaths = []string{"/sys/libssl.so.3", "/app/libssl.so.1.1", "/other/libssl.so.3"}
	cfg.Libraries = []LibraryInfo{
		{Path: "/sys/libssl.so.3", SslVersion: "openssl 3.0.2", SslBpfFile: asset30, MasterHookFuncs: masterKeyHookFuncs},
		{Path: "/app/libssl.so.1.1", SslVersion: "openssl 1.1.1w", SslBpfFile: asset111, MasterHookFuncs: masterKeyHookFuncs},
		{Path: "/other/libssl.so.3", SslVersion: "openssl 3.0.2", SslBpfFile: asset30, MasterHookFuncs: masterKeyHookFuncs},
	}
	return cfg
}

func TestSetupManagerMultipleLibraries(t *testing.T) {
	for _, tc := range []struct {
		name, mode, source string
		shared             []string // maps or probes only the first manager carries
	}{
		{"text hook", handlers.ModeText, handlers.TextSourceHook, []string{"connect_events", "kprobe_sys_connect|probe_connect|__sys_connect"}},
		{"keylog", handlers.ModeKeylog, "", nil},
		{"pcapng", handlers.ModePcapng, "", []string{"skb_events", "network_map", "|" + base.TcFuncNameIngress + "|lo", "|tcp_sendmsg|tcp_sendmsg"}},
		{"text pcapng source", handlers.ModeText, handlers.TextSourcePcapng, []string{"skb_events", "|" + base.TcFuncNameEgress + "|lo"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := multiLibraryConfig(tc.mode, tc.source, t)
			probe := newSetupProbe(t, cfg)
			groups := groupLibrariesByAsset(cfg.libraries())
			require.NoError(t, probe.setupManager(groups))
			requireUniqueProbeIDs(t, probe)

			layouts := layoutOf(probe)
			require.Len(t, layouts, 2, "one manager per asset")
			require.Equal(t, asset30, layouts[0].asset)
			require.Equal(t, []string{"/other/libssl.so.3", "/sys/libssl.so.3"}, layouts[0].binaries)
			require.Equal(t, asset111, layouts[1].asset)
			require.Equal(t, []string{"/app/libssl.so.1.1"}, layouts[1].binaries)

			packets := tc.mode == handlers.ModePcapng || tc.source == handlers.TextSourcePcapng
			require.Equal(t, packets, layouts[0].packets)
			require.False(t, layouts[1].packets)
			for _, item := range tc.shared {
				require.True(t, containsItem(layouts[0], item), "first manager lacks %s", item)
				require.False(t, containsItem(layouts[1], item), "second manager carries %s", item)
			}

			// Each manager reads its own event map; all of them share the
			// decoders, and so the handlers, registered once.
			eventMap := "mastersecret_events"
			if tc.source == handlers.TextSourceHook {
				eventMap = "tls_events"
			}
			for _, layout := range layouts {
				require.Contains(t, layout.maps, eventMap)
			}
			require.Contains(t, probe.mapNameToDecoder, eventMap)
		})
	}
}

func containsItem(layout managerLayout, item string) bool {
	for _, m := range layout.maps {
		if m == item {
			return true
		}
	}
	for _, p := range layout.probes {
		// "|func|target" matches that probe under any UID.
		if p == item || strings.HasPrefix(item, "|") && strings.HasSuffix(p, item) {
			return true
		}
	}
	return false
}

// A single library keeps the historical one-manager layout and probe UIDs.
func TestSetupManagerSingleLibraryLayout(t *testing.T) {
	const path = "/usr/lib/libssl.so.3"
	connect := []string{
		"kprobe_inet_accept|probe_inet_accept|inet_accept",
		"kprobe_sys_accept4|probe_connect|__sys_accept4",
		"kprobe_sys_connect|probe_connect|__sys_connect",
		"kprobe_sys_inet_stream_connect|probe_inet_stream_connect|inet_stream_connect",
		"kprobe_tcp_v4_destroy_sock|probe_tcp_v4_destroy_sock|tcp_v4_destroy_sock",
		"kretprobe_sys_accept4|retprobe_accept4|__sys_accept4",
		"kretprobe_sys_connect|retprobe_connect|__sys_connect",
	}
	text := []string{
		"|probe_entry_SSL_read|SSL_read",
		"|probe_entry_SSL_write|SSL_write",
		"|probe_ret_SSL_read|SSL_read",
		"|probe_ret_SSL_write|SSL_write",
		"uprobe_ssl_set_fd|probe_SSL_set_fd|SSL_set_fd",
		"uprobe_ssl_set_rfd|probe_SSL_set_fd|SSL_set_rfd",
		"uprobe_ssl_set_wfd|probe_SSL_set_fd|SSL_set_wfd",
	}
	var masterKey []string
	for _, fn := range masterKeyHookFuncs {
		masterKey = append(masterKey, "uprobe_smk_"+fn+"|probe_ssl_master_key|"+fn)
	}
	packet := []string{
		"|" + base.TcFuncNameEgress + "|lo",
		"|" + base.TcFuncNameIngress + "|lo",
		"|tcp_sendmsg|tcp_sendmsg",
		"|trace_udp_send_skb|udp_send_skb",
		"|trace_udp_v6_send_skb|udp_v6_send_skb",
		"|udp_sendmsg|udp_sendmsg",
	}
	sorted := func(parts ...[]string) []string {
		var all []string
		for _, part := range parts {
			all = append(all, part...)
		}
		sort.Strings(all)
		return all
	}
	for _, tc := range []struct {
		name, mode, source string
		maps, probes       []string
	}{
		{"text hook", handlers.ModeText, handlers.TextSourceHook,
			[]string{"connect_events", "tls_events"}, sorted(text, connect)},
		{"keylog", handlers.ModeKeylog, "",
			[]string{"mastersecret_events"}, sorted(masterKey)},
		{"pcapng", handlers.ModePcapng, "",
			[]string{"mastersecret_events", "network_map", "skb_data_buffer_heap", "skb_events"}, sorted(packet, masterKey)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := multiLibraryConfig(tc.mode, tc.source, t)
			cfg.OpensslPaths, cfg.Libraries = nil, nil
			cfg.OpensslPath, cfg.SslVersion, cfg.SslBpfFile = path, "openssl 3.0.2", asset30
			cfg.MasterHookFuncs = masterKeyHookFuncs
			probe := newSetupProbe(t, cfg)
			require.NoError(t, probe.setupManager(groupLibrariesByAsset(cfg.libraries())))
			layouts := layoutOf(probe)
			require.Len(t, layouts, 1)
			require.Equal(t, asset30, layouts[0].asset)
			require.Equal(t, tc.maps, layouts[0].maps)
			require.Equal(t, tc.probes, layouts[0].probes)
			require.Equal(t, []string{path}, layouts[0].binaries)
		})
	}
}

// Close stops only the managers Start tried to initialize, so a failure on a
// later library does not trip over managers that never loaded.
func TestProbe_CloseSkipsManagersNeverInitialized(t *testing.T) {
	cfg := multiLibraryConfig(handlers.ModeKeylog, "", t)
	probe := newSetupProbe(t, cfg)
	require.NoError(t, probe.setupManager(groupLibrariesByAsset(cfg.libraries())))
	require.Len(t, probe.managers, 2)
	for _, lm := range probe.managers {
		require.False(t, lm.initAttempted)
	}
	for i := 0; i < 2; i++ {
		require.NoError(t, probe.Close())
	}
}
