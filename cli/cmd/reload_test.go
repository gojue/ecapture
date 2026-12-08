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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/gojue/ecapture/v2/internal/domain"
	captureerrors "github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/factory"
	"github.com/gojue/ecapture/v2/internal/probe/base"
	bashProbe "github.com/gojue/ecapture/v2/internal/probe/bash"
)

// reloadCleanupProbe attaches nothing. Its Close reports a configurable error
// so the reload path can be driven without BPF.
type reloadCleanupProbe struct {
	*base.BaseProbe
	closeErr error
}

func (p *reloadCleanupProbe) Close() error {
	return errors.Join(p.BaseProbe.Close(), p.closeErr)
}

type reloadProbeRecorder struct {
	mu     sync.Mutex
	probes []*reloadCleanupProbe
}

func (r *reloadProbeRecorder) create(closeErrs ...error) func() (domain.Probe, error) {
	return func() (domain.Probe, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		p := &reloadCleanupProbe{BaseProbe: base.NewBaseProbe("reload-test")}
		if n := len(r.probes); n < len(closeErrs) {
			p.closeErr = closeErrs[n]
		}
		r.probes = append(r.probes, p)
		return p, nil
	}
}

func (r *reloadProbeRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.probes)
}

func (r *reloadProbeRecorder) last() *reloadCleanupProbe {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.probes[len(r.probes)-1]
}

var reloadProbeTypes atomic.Uint64

// The factory keeps registrations for the process lifetime; -count reruns
// need a fresh name.
func uniqueReloadProbeType(prefix string) factory.ProbeType {
	return factory.ProbeType(fmt.Sprintf("%s-%d", prefix, reloadProbeTypes.Add(1)))
}

func freeLoopbackAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func postReload(t *testing.T, address string) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	var resp *http.Response
	var err error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		resp, err = client.Post("http://"+address+"/bash", "application/json", strings.NewReader("{}"))
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("reload request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func runReloadScenario(t *testing.T, probeType factory.ProbeType, recorder *reloadProbeRecorder) (int, string, <-chan error) {
	t.Helper()
	cfg := bashProbe.NewConfig()
	if err := cfg.Validate(); err != nil {
		t.Skipf("bash probe configuration is unavailable on this host: %v", err)
	}
	address := freeLoopbackAddress(t)
	previous := globalConf
	globalConf = CLIConfig{Outputs: []string{filepath.Join(t.TempDir(), "runtime.log")}, ConfigListen: address}
	t.Cleanup(func() { globalConf = previous })

	result := make(chan error, 1)
	go func() { result <- runProbe(probeType, cfg) }()
	status, body := postReload(t, address)
	return status, body, result
}

func waitRunProbe(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("runProbe did not return")
		return nil
	}
}

// A cleanup error from the previous generation must not end the process while
// a valid candidate is waiting to be started.
func TestReloadContinuesAfterPreviousGenerationCleanupError(t *testing.T) {
	recorder := &reloadProbeRecorder{}
	probeType := uniqueReloadProbeType("reload-cleanup-error")
	if err := factory.RegisterProbe(probeType, recorder.create(errors.New("previous generation cleanup failed"))); err != nil {
		t.Fatal(err)
	}
	status, body, result := runReloadScenario(t, probeType, recorder)
	if status != http.StatusOK {
		select {
		case err := <-result:
			t.Fatalf("reload status = %d (%s); runProbe returned %v", status, body, err)
		default:
			t.Fatalf("reload status = %d (%s)", status, body)
		}
	}
	if recorder.count() != 2 {
		t.Fatalf("probe generations = %d, want 2", recorder.count())
	}
	select {
	case err := <-result:
		t.Fatalf("runProbe ended after a cleanup-only reload error: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	terminal := &captureerrors.PipelineError{Stage: "test", Reason: "stop"}
	recorder.last().Fail(terminal)
	if err := waitRunProbe(t, result); !errors.Is(err, terminal) {
		t.Fatalf("runProbe result = %v, want the second generation's failure", err)
	}
}

// A terminal failure of the previous generation still ends the run: reload
// must not hide it behind a fresh generation.
func TestReloadStopsAfterPreviousGenerationTerminalFailure(t *testing.T) {
	recorder := &reloadProbeRecorder{}
	probeType := uniqueReloadProbeType("reload-terminal-failure")
	terminal := &captureerrors.PipelineError{Stage: "test", Reason: "terminated"}
	if err := factory.RegisterProbe(probeType, recorder.create(terminal)); err != nil {
		t.Fatal(err)
	}
	status, body, result := runReloadScenario(t, probeType, recorder)
	if status == http.StatusOK {
		t.Fatalf("reload acknowledged after a terminal failure: %s", body)
	}
	if err := waitRunProbe(t, result); !errors.Is(err, terminal) {
		t.Fatalf("runProbe result = %v, want the terminal failure", err)
	}
	if recorder.count() != 1 {
		t.Fatalf("probe generations = %d, want 1", recorder.count())
	}
}

func TestCloseForReloadClassifiesErrors(t *testing.T) {
	logger := zerolog.New(io.Discard)
	newGeneration := func(closeErr error) *probeGeneration {
		ctx, cancel := context.WithCancel(context.Background())
		return &probeGeneration{probe: &reloadCleanupProbe{BaseProbe: base.NewBaseProbe("reload-test"), closeErr: closeErr}, ctx: ctx, cancel: cancel}
	}

	cleanup := errors.New("cleanup failed")
	generation := newGeneration(cleanup)
	if err := closeForReload(generation, nil, &logger); err != nil {
		t.Fatalf("cleanup-only close error aborted reload: %v", err)
	}
	if generation.ctx.Err() == nil {
		t.Fatal("previous generation context was not cancelled")
	}

	failed := newGeneration(cleanup)
	failed.failed = true
	if err := closeForReload(failed, nil, &logger); !errors.Is(err, cleanup) {
		t.Fatalf("close error of a failed generation = %v", err)
	}

	terminal := &captureerrors.PipelineError{Stage: "test", Reason: "terminated"}
	if err := closeForReload(newGeneration(terminal), nil, &logger); !errors.Is(err, terminal) {
		t.Fatalf("terminal close error = %v", err)
	}

	failures := make(chan error, 1)
	outputErr := errors.New("output failed")
	failures <- outputErr
	if err := closeForReload(newGeneration(nil), failures, &logger); !errors.Is(err, outputErr) {
		t.Fatalf("output failure = %v", err)
	}
	if err := closeForReload(nil, nil, &logger); err != nil {
		t.Fatalf("nil generation: %v", err)
	}
}
