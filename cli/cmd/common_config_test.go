//go:build !ecap_android
// +build !ecap_android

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

package cmd

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	confighttp "github.com/gojue/ecapture/v2/cli/http"
	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/factory"
	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
	bashProbe "github.com/gojue/ecapture/v2/internal/probe/bash"
	gnutlsProbe "github.com/gojue/ecapture/v2/internal/probe/gnutls"
	gotlsProbe "github.com/gojue/ecapture/v2/internal/probe/gotls"
	monitorProbe "github.com/gojue/ecapture/v2/internal/probe/monitor"
	mysqlProbe "github.com/gojue/ecapture/v2/internal/probe/mysql"
	nsprProbe "github.com/gojue/ecapture/v2/internal/probe/nspr"
	opensslProbe "github.com/gojue/ecapture/v2/internal/probe/openssl"
	postgresProbe "github.com/gojue/ecapture/v2/internal/probe/postgres"
	zshProbe "github.com/gojue/ecapture/v2/internal/probe/zsh"
)

type commonTextConfig struct {
	*config.BaseConfig
}

func (c *commonTextConfig) Validate() error {
	return c.BaseConfig.ValidateTextOutput()
}

func TestHelpDisplaysCommandExamples(t *testing.T) {
	for _, cmd := range append([]*cobra.Command{rootCmd}, rootCmd.Commands()...) {
		if !cmd.HasExample() {
			continue
		}
		t.Run(cmd.Name(), func(t *testing.T) {
			var help strings.Builder
			cmd.SetOut(&help)
			defer cmd.SetOut(nil)
			if err := usageFunc(cmd); err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(cmd.Example, "\n") {
				if !strings.Contains(help.String(), line) {
					t.Errorf("help is missing example %q", line)
				}
			}
		})
	}
}

func TestEveryCobraCommandAppliesCommonConfig(t *testing.T) {
	originalGlobal := globalConf
	originalRunner := runConfiguredProbeFunc
	defer func() {
		globalConf = originalGlobal
		runConfiguredProbeFunc = originalRunner
	}()

	globalConf = CLIConfig{
		CommonConfig: config.CommonConfig{
			Pid:                101,
			Uid:                202,
			Debug:              true,
			Hex:                true,
			BTFMode:            config.BTFModeNonCore,
			ByteCodeFileMode:   config.ByteCodeFileNonCore,
			TruncateSize:       303,
			EventCollectorAddr: "/tmp/cli-common-events.log",
			EventRotateSizeMB:  4,
			EventRotateSeconds: 5,
			CGroupPath:         "/sys/fs/cgroup/cli-common",
			PerfReorder:        true,
			PerfReorderLagMs:   6,
		},
		PerCpuMapPages: 7,
		Outputs:        []string{"stdout", "/tmp/cli-records.jsonl"},
	}

	var capturedType factory.ProbeType
	var capturedConfig domain.Configuration
	runConfiguredProbeFunc = func(probeType factory.ProbeType, probeConfig domain.Configuration) error {
		capturedType = probeType
		capturedConfig = probeConfig
		return nil
	}

	tests := []struct {
		name      string
		probeType factory.ProbeType
		run       func() error
	}{
		{
			name:      "tls",
			probeType: factory.ProbeTypeOpenSSL,
			run: func() error {
				opensslConfig = opensslProbe.NewConfig()
				return openSSLCommandFunc(opensslCmd, nil)
			},
		},
		{
			name:      "gotls",
			probeType: factory.ProbeTypeGoTLS,
			run: func() error {
				gotlsConfig = gotlsProbe.NewConfig()
				return goTLSCommandFunc(gotlsCmd, nil)
			},
		},
		{
			name:      "gnutls",
			probeType: factory.ProbeTypeGnuTLS,
			run: func() error {
				gnutlsConfig = gnutlsProbe.NewConfig()
				return gnuTlsCommandFunc(gnutlsCmd, nil)
			},
		},
		{
			name:      "bash",
			probeType: factory.ProbeTypeBash,
			run: func() error {
				bashConfig = bashProbe.NewConfig()
				return bashCommandFunc(bashCmd, nil)
			},
		},
		{
			name:      "zsh",
			probeType: factory.ProbeTypeZsh,
			run: func() error {
				zshConfig = zshProbe.NewConfig()
				return zshCommandFunc(zshCmd, nil)
			},
		},
		{
			name:      "mysqld",
			probeType: factory.ProbeTypeMySQL,
			run: func() error {
				mysqlConfig = mysqlProbe.NewConfig()
				return mysqldCommandFunc(mysqldCmd, nil)
			},
		},
		{
			name:      "postgres",
			probeType: factory.ProbeTypePostgres,
			run: func() error {
				postgresConfig = postgresProbe.NewConfig()
				return postgresCommandFunc(postgresCmd, nil)
			},
		},
		{
			name:      "nspr",
			probeType: factory.ProbeTypeNSPR,
			run: func() error {
				nsprConfig = nsprProbe.NewConfig()
				return nssCommandFunc(nssCmd, nil)
			},
		},
		{
			name:      "monitor",
			probeType: factory.ProbeTypeMonitor,
			run: func() error {
				monitorConfig = monitorProbe.NewConfig()
				return monitorCommandFunc(monitorCmd, nil)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capturedType = ""
			capturedConfig = nil
			if err := test.run(); err != nil {
				t.Fatal(err)
			}
			if capturedType != test.probeType {
				t.Fatalf("probe type = %q, want %q", capturedType, test.probeType)
			}
			if capturedConfig == nil {
				t.Fatal("command did not invoke the common probe runner")
			}
			common, err := config.CommonConfigFrom(capturedConfig)
			if err != nil {
				t.Fatal(err)
			}
			want := globalConf.CommonConfig
			want.PerCpuMapSize = globalConf.PerCpuMapPages * os.Getpagesize()
			if common != want {
				t.Fatalf("common config = %#v, want %#v", common, want)
			}
			baseConfig, err := config.BaseConfigFor(capturedConfig)
			if err != nil {
				t.Fatal(err)
			}
			if baseConfig.RuntimeOutput != nil {
				t.Fatal("process-lifetime output dependencies leaked into common config copying")
			}
		})
	}
}

func TestEveryTextProbeRejectsUnsupportedEventDestination(t *testing.T) {
	tests := []struct {
		name   string
		config domain.Configuration
	}{
		{name: "bash", config: bashProbe.NewConfig()},
		{name: "zsh", config: zshProbe.NewConfig()},
		{name: "mysqld", config: mysqlProbe.NewConfig()},
		{name: "postgres", config: postgresProbe.NewConfig()},
		{name: "nspr", config: nsprProbe.NewConfig()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			baseConfig, err := config.BaseConfigFor(test.config)
			if err != nil {
				t.Fatal(err)
			}
			baseConfig.EventCollectorAddr = "udp://127.0.0.1:9"
			err = test.config.Validate()
			if err == nil {
				t.Fatal("unsupported event destination was accepted")
			}
			if !strings.Contains(err.Error(), "unsupported") {
				t.Fatalf("validation error %q does not explain the unsupported destination", err)
			}
		})
	}
}

func TestPrepareReloadConfigReattachesProcessLifetimeOutputs(t *testing.T) {
	current := &commonTextConfig{BaseConfig: config.NewBaseConfig()}
	current.Pid = 7

	candidate := &commonTextConfig{BaseConfig: config.NewBaseConfig()}
	patch, err := config.DecodeCommonConfigPatch([]byte(`{"pid":42}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = patch.Apply(candidate); err != nil {
		t.Fatal(err)
	}
	recorder := &typedOutputRecorder{}
	runtimeOutputs := &outputpipeline.RuntimeDependencies{
		EventSinks:          []domain.CapturedEventSink{recorder},
		SuppressDefaultText: true,
		Module:              "tls",
	}
	update := &confighttp.ConfigUpdate{Config: candidate, CommonPatch: patch}

	for i := 0; i < 2; i++ {
		if err = prepareReloadConfig(current, update, runtimeOutputs); err != nil {
			t.Fatal(err)
		}
	}
	if current.Pid != 7 || candidate.Pid != 42 {
		t.Fatal("reload mutated active config or lost the requested update")
	}
	if candidate.RuntimeOutput == nil || candidate.RuntimeOutput == runtimeOutputs {
		t.Fatal("runtime output dependencies were not reattached as a clone")
	}
	if !candidate.RuntimeOutput.SuppressDefaultText || candidate.RuntimeOutput.Module != "tls" || candidate.RuntimeOutput.EventSinks[0] != recorder {
		t.Fatal("reload lost process-lifetime routing")
	}
	candidate.RuntimeOutput.EventSinks[0] = nil
	if runtimeOutputs.EventSinks[0] != recorder {
		t.Fatal("reload dependency slices alias the active process routing")
	}
}

func TestPrepareReloadConfigRejectsRemovedOutputFields(t *testing.T) {
	for _, payload := range []string{
		`{"event_collector_addr":""}`, `{"event_rotate_size_mb":0}`, `{"event_rotate_seconds":0}`,
	} {
		t.Run(payload, func(t *testing.T) {
			current := &commonTextConfig{BaseConfig: config.NewBaseConfig()}
			current.Pid = 17
			candidate := &commonTextConfig{BaseConfig: config.NewBaseConfig()}
			patch, err := config.DecodeCommonConfigPatch([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}
			if err = patch.Apply(candidate); err != nil {
				t.Fatal(err)
			}
			update := &confighttp.ConfigUpdate{Config: candidate, CommonPatch: patch}
			if err = prepareReloadConfig(current, update, &outputpipeline.RuntimeDependencies{}); err == nil {
				t.Fatal("removed output field was accepted, including an explicit empty/zero value")
			}
			if current.Pid != 17 || candidate.RuntimeOutput != nil {
				t.Fatal("rejected update changed active configuration or output dependencies")
			}
		})
	}
}

func TestPrepareReloadConfigRejectsDifferentProbeType(t *testing.T) {
	current := opensslProbe.NewConfig()
	candidate := gotlsProbe.NewConfig()
	update := &confighttp.ConfigUpdate{Config: candidate}
	if err := prepareReloadConfig(current, update, &outputpipeline.RuntimeDependencies{}); err == nil {
		t.Fatal("reload accepted another probe type")
	}
}

func TestTLSModuleTextSourceFlags(t *testing.T) {
	oldOpenSSL, oldGoTLS, oldGnuTLS, oldRunner := opensslConfig, gotlsConfig, gnutlsConfig, runConfiguredProbeFunc
	t.Cleanup(func() {
		opensslConfig, gotlsConfig, gnutlsConfig, runConfiguredProbeFunc = oldOpenSSL, oldGoTLS, oldGnuTLS, oldRunner
	})
	runConfiguredProbeFunc = func(factory.ProbeType, domain.Configuration) error { return nil }
	for _, module := range []struct {
		name    string
		command *cobra.Command
		setup   func(string) (*string, *string, *string, func(*cobra.Command, []string) error)
	}{
		{"tls", opensslCmd, func(mode string) (*string, *string, *string, func(*cobra.Command, []string) error) {
			opensslConfig = opensslProbe.NewConfig()
			opensslConfig.CaptureMode = mode
			return &opensslConfig.TextSource, &opensslConfig.KeylogFile, &opensslConfig.PcapFile, openSSLCommandFunc
		}},
		{"gotls", gotlsCmd, func(mode string) (*string, *string, *string, func(*cobra.Command, []string) error) {
			gotlsConfig = gotlsProbe.NewConfig()
			gotlsConfig.CaptureMode = mode
			return &gotlsConfig.TextSource, &gotlsConfig.KeylogFile, &gotlsConfig.PcapFile, goTLSCommandFunc
		}},
		{"gnutls", gnutlsCmd, func(mode string) (*string, *string, *string, func(*cobra.Command, []string) error) {
			gnutlsConfig = gnutlsProbe.NewConfig()
			gnutlsConfig.CaptureMode = mode
			return &gnutlsConfig.TextSource, &gnutlsConfig.KeylogFile, &gnutlsConfig.PcapFile, gnuTlsCommandFunc
		}},
	} {
		t.Run(module.name, func(t *testing.T) {
			defaultSource := module.command.PersistentFlags().Lookup("text-source").DefValue
			if defaultSource != handlers.TextSourcePcapng {
				t.Fatalf("default source = %q", defaultSource)
			}
			for _, test := range []struct {
				name, mode, wantSource, wantKeylog, wantPcap string
				args                                         []string
				wantErr                                      bool
			}{
				{name: "default text", mode: "text", wantSource: "pcapng"},
				{name: "empty mode", wantSource: "pcapng"},
				{name: "explicit empty source", mode: "text", args: []string{"--text-source="}, wantSource: "pcapng"},
				{name: "explicit hook", mode: "text", args: []string{"--text-source=hook"}, wantSource: "hook"},
				{name: "optional artifacts", mode: "text", args: []string{"--keylogfile=capture.keys", "--pcapfile=capture.pcapng"}, wantSource: "pcapng", wantKeylog: "capture.keys", wantPcap: "capture.pcapng"},
				{name: "keylog", mode: "keylog", args: []string{"--keylogfile=capture.keys"}, wantSource: "hook", wantKeylog: "capture.keys"},
				{name: "pcapng", mode: "pcapng", args: []string{"--pcapfile=capture.pcapng"}, wantSource: "hook", wantPcap: "capture.pcapng"},
				{name: "reject explicit nontext source", mode: "keylog", args: []string{"--text-source=pcapng"}, wantErr: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					source, keylog, pcap, run := module.setup(test.mode)
					command := &cobra.Command{Use: module.name}
					command.Flags().StringVar(source, "text-source", defaultSource, "")
					command.Flags().StringVar(keylog, "keylogfile", "", "")
					command.Flags().StringVar(pcap, "pcapfile", "", "")
					if err := command.ParseFlags(test.args); err != nil {
						t.Fatal(err)
					}
					if err := run(command, nil); (err != nil) != test.wantErr {
						t.Fatalf("command error = %v, wantErr %v", err, test.wantErr)
					}
					if test.wantErr {
						return
					}
					if *source != test.wantSource || *keylog != test.wantKeylog || *pcap != test.wantPcap {
						t.Fatalf("source/artifacts = %q/%q/%q, want %q/%q/%q", *source, *keylog, *pcap, test.wantSource, test.wantKeylog, test.wantPcap)
					}
				})
			}
		})
	}
}
