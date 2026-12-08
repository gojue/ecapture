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
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	manager "github.com/gojue/ebpfmanager"

	"github.com/gojue/ecapture/v2/assets"
	"github.com/gojue/ecapture/v2/internal/config"
	outputpipeline "github.com/gojue/ecapture/v2/internal/output"
)

func TestNewProbe(t *testing.T) {
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() error = %v", err)
	}
	if probe == nil {
		t.Fatal("NewProbe() returned nil")
		return
	}
	if probe.Name() != "OpenSSL" {
		t.Errorf("Name() = %v, want 'OpenSSL'", probe.Name())
	}
}

func TestTLSRelocationTargets(t *testing.T) {
	for _, tc := range []struct {
		name, asset string
		android     bool
		wantKernel  bool
	}{
		{"android-core", "bytecode/boringssl_a_13_kern_core.o", true, true},
		{"android-noncore", "bytecode/boringssl_a_13_kern_noncore.o", true, false},
		{"linux-core", "bytecode/openssl_3_0_0_kern_core.o", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewConfig()
			cfg.IsAndroid = tc.android
			probe := &Probe{config: cfg}
			opts, err := probe.getManagerOptions(tc.asset)
			if tc.wantKernel && errors.Is(err, btf.ErrNotSupported) {
				t.Skip("host has no kernel BTF")
			}
			if err != nil {
				t.Fatal(err)
			}
			spec := opts.VerifierOptions.Programs.KernelTypes
			if (spec != nil) != tc.wantKernel {
				t.Fatalf("explicit kernel types = %t, want %t", spec != nil, tc.wantKernel)
			}
			if spec != nil {
				var sock *btf.Struct
				if err := spec.TypeByName("sock", &sock); err != nil {
					t.Fatalf("kernel types for connection probes: %v", err)
				}
			}
		})
	}
}

func TestProbe_Initialize(t *testing.T) {
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() failed: %v", err)
	}

	cfg := NewConfig()
	cfg.OpensslPath = "/nonexistent/path/libssl.so.1.1"

	// Test that Initialize returns an error when the openssl path does not exist
	ctx := context.Background()

	err = probe.Initialize(ctx, cfg)
	if err == nil {
		t.Error("Initialize() with non-existent openssl path should return error")
	}
}

func TestProbe_Initialize_InvalidConfig(t *testing.T) {
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() failed: %v", err)
	}

	// Use a non-existent path to ensure config validation fails reliably
	cfg := NewConfig()
	cfg.OpensslPath = "/nonexistent/path/libssl.so.1.1"

	ctx := context.Background()

	err = probe.Initialize(ctx, cfg)
	if err == nil {
		t.Error("Initialize() with invalid config should return error")
	}
}

func TestProbe_SetOutput(t *testing.T) {
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() failed: %v", err)
	}

	buf := &bytes.Buffer{}
	probe.SetOutput(buf)

	if probe.output != buf {
		t.Error("SetOutput() did not set output correctly")
	}
}

func TestProbe_Close(t *testing.T) {
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() failed: %v", err)
	}

	// Close without initializing - should handle gracefully
	// We can't test this directly because BaseProbe requires initialization
	// Just test that the probe was created successfully
	if probe == nil {
		t.Error("Probe should not be nil")
	}
}

// Close must stop the connection cache sweeper on both the initialized and
// the uninitialized (no logger) paths, so no goroutine outlives the probe.
func TestProbe_CloseStopsConnectionSweeper(t *testing.T) {
	for _, initialize := range []bool{false, true} {
		probe, err := NewProbe()
		if err != nil {
			t.Fatal(err)
		}
		if initialize {
			cfg := config.NewBaseConfig()
			cfg.SetRuntimeOutput(&outputpipeline.RuntimeDependencies{SuppressDefaultText: true})
			if err := probe.BaseProbe.Initialize(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
		}
		probe.connections.observe(connEvent(1, 3, 10))
		probe.connections.mu.RLock()
		done := probe.connections.sweeperDone
		probe.connections.mu.RUnlock()
		if done == nil {
			t.Fatal("sweeper not started")
		}
		if err := probe.Close(); err != nil {
			t.Fatalf("Close() (initialized=%t): %v", initialize, err)
		}
		select {
		case <-done:
		default:
			t.Fatalf("sweeper still running after Close (initialized=%t)", initialize)
		}
	}
}

// Exercise the real manager with generated assets, but fail constant editing
// before any BPF syscall. A manager can exist without an initialized collection;
// closing the probe must still release its other resources without panicking.
func TestProbe_CloseAfterManagerInitFailure(t *testing.T) {
	names := assets.AssetNames()
	if len(names) == 0 {
		t.Skip("requires generated bytecode and the ebpfassets build tag")
	}
	for _, suffix := range []string{"_core.o", "_noncore.o"} {
		for _, name := range names {
			if !strings.HasSuffix(name, suffix) {
				continue
			}
			t.Run(suffix, func(t *testing.T) {
				bytecode, err := assets.Asset(name)
				if err != nil {
					t.Fatal(err)
				}
				probe, err := NewProbe()
				if err != nil {
					t.Fatal(err)
				}
				cfg := config.NewBaseConfig()
				cfg.SetRuntimeOutput(&outputpipeline.RuntimeDependencies{SuppressDefaultText: true})
				if err := probe.BaseProbe.Initialize(context.Background(), cfg); err != nil {
					t.Fatal(err)
				}
				reader, err := os.CreateTemp(t.TempDir(), "reader")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = reader.Close() })
				probe.TrackReader(reader)
				probe.bpfManager = &manager.Manager{}
				const missingConstant = "ecapture_test_missing_constant"
				err = probe.bpfManager.InitWithOptions(bytes.NewReader(bytecode), manager.Options{
					ConstantEditors: []manager.ConstantEditor{{
						Name: missingConstant, Value: uint64(1), FailOnMissing: true,
					}},
				})
				if err == nil || !strings.Contains(err.Error(), missingConstant) {
					t.Fatalf("expected missing constant error before collection load, got %v", err)
				}
				for i := 0; i < 2; i++ {
					if err := probe.Close(); err != nil {
						t.Fatalf("Close() attempt %d: %v", i+1, err)
					}
				}
				if _, err := reader.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("tracked reader was not closed: %v", err)
				}
			})
			break
		}
	}
}

func TestProbe_Events(t *testing.T) {
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() failed: %v", err)
	}

	events := probe.Events()
	// Should return empty slice for stub implementation
	if events == nil {
		t.Error("Events() returned nil")
	}
}

func TestProbe_Lifecycle(t *testing.T) {
	// Test basic lifecycle without full initialization
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() failed: %v", err)
	}

	// Set output
	var buf bytes.Buffer
	probe.SetOutput(&buf)

	// Just test that basic methods work
	if probe.Name() != "OpenSSL" {
		t.Errorf("Name() = %v, want 'OpenSSL'", probe.Name())
	}
}

func TestProbe_WithRealOutput(t *testing.T) {
	probe, err := NewProbe()
	if err != nil {
		t.Fatalf("NewProbe() failed: %v", err)
	}

	// Test with a real writer
	var buf bytes.Buffer
	probe.SetOutput(io.Writer(&buf))

	if probe.output == nil {
		t.Error("Output writer not set")
	}
}
