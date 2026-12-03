// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package tcp

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// fakeFeatures builds the fexit feature probes with the named one failing.
func fakeFeatures(failing string) []hookFeature {
	var fs []hookFeature
	for _, name := range []string{featTracing, featFuncArg, featFuncRet, featKernelBTF} {
		name := name
		fs = append(fs, hookFeature{name: name, probe: func() error {
			if name == failing {
				return errors.New("not supported")
			}
			return nil
		}})
	}
	return fs
}

func TestHookModeSelection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		requested  string
		failing    string
		wantMode   string
		wantReason string // substring; "" means the reason must be empty
		wantErr    bool
	}{
		{name: "auto, all ok", requested: HookAuto, wantMode: HookFexit},
		{name: "auto, no tracing type", requested: HookAuto, failing: featTracing, wantMode: HookKprobe, wantReason: "tracing"},
		{name: "auto, no get_func_arg", requested: HookAuto, failing: featFuncArg, wantMode: HookKprobe, wantReason: "bpf_get_func_arg"},
		{name: "auto, no get_func_ret", requested: HookAuto, failing: featFuncRet, wantMode: HookKprobe, wantReason: "bpf_get_func_ret"},
		{name: "auto, no kernel BTF", requested: HookAuto, failing: featKernelBTF, wantMode: HookKprobe, wantReason: "BTF"},
		{name: "forced kprobe", requested: HookKprobe, wantMode: HookKprobe, wantReason: "--hook kprobe"},
		{name: "forced kprobe does not probe", requested: HookKprobe, failing: featTracing, wantMode: HookKprobe, wantReason: "--hook kprobe"},
		{name: "forced fexit, all ok", requested: HookFexit, wantMode: HookFexit},
		{name: "forced fexit, no tracing type", requested: HookFexit, failing: featTracing, wantErr: true},
		{name: "forced fexit, no get_func_ret", requested: HookFexit, failing: featFuncRet, wantErr: true},
		{name: "bogus", requested: "bogus", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probed := 0
			fs := fakeFeatures(tc.failing)
			for i := range fs {
				p := fs[i].probe
				fs[i].probe = func() error { probed++; return p() }
			}
			got, err := selectHookMode(tc.requested, fs)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("selectHookMode(%q) = %+v, want an error", tc.requested, got)
				}
				if tc.failing != "" && !strings.Contains(err.Error(), tc.failing) {
					t.Errorf("error %q does not name the failing feature %q", err, tc.failing)
				}
				return
			}
			if err != nil {
				t.Fatalf("selectHookMode(%q): %v", tc.requested, err)
			}
			if got.mode != tc.wantMode {
				t.Errorf("mode = %q, want %q", got.mode, tc.wantMode)
			}
			if tc.wantReason == "" && got.reason != "" {
				t.Errorf("reason = %q, want empty", got.reason)
			}
			if tc.wantReason != "" && !strings.Contains(got.reason, tc.wantReason) {
				t.Errorf("reason = %q, want it to contain %q", got.reason, tc.wantReason)
			}
			if tc.requested == HookKprobe && probed != 0 {
				t.Errorf("--hook kprobe ran %d feature probes, want 0", probed)
			}
		})
	}
}

// TestFexitFeaturesOrder: kernel BTF is probed first. The helper probes load a
// program attached to tcp_sendmsg, which is resolved in the kernel BTF, so on a
// BTF-less kernel they fail with a less precise error.
func TestFexitFeaturesOrder(t *testing.T) {
	var got []string
	for _, f := range fexitFeatures() {
		got = append(got, f.name)
	}
	want := []string{featKernelBTF, featTracing, featFuncArg, featFuncRet}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("fexit feature order = %v, want %v", got, want)
	}
}

func TestHookWarningText(t *testing.T) {
	for _, tc := range []struct {
		ncpu  int
		slots int
	}{{1, 10}, {4, 10}, {5, 10}, {6, 12}, {12, 24}, {96, 192}} {
		w := kprobeWarning("--hook kprobe", tc.ncpu)
		for _, sub := range []string{
			"tcp module: WARNING: kretprobe return slots are limited to max(10, 2*CPUs)=" + strconv.Itoa(tc.slots) + " for the whole host;",
			"docs/issues/0004",
			"Reason: --hook kprobe",
		} {
			if !strings.Contains(w, sub) {
				t.Errorf("ncpu=%d: warning %q lacks %q", tc.ncpu, w, sub)
			}
		}
		if strings.Contains(w, "\n") || strings.Contains(w, "—") {
			t.Errorf("warning must be one line without em-dashes: %q", w)
		}
	}
	want := "tcp module: WARNING: kretprobe return slots are limited to max(10, 2*CPUs)=24 for the whole host; " +
		"threads blocked in tcp_recvmsg or tcp_sendmsg in any cgroup consume them and missed returns are dropped " +
		"silently (traffic-capture docs/issues/0004). Reason: helper bpf_get_func_ret unavailable: x"
	if got := kprobeWarning("helper bpf_get_func_ret unavailable: x", 12); got != want {
		t.Errorf("warning =\n%q\nwant\n%q", got, want)
	}
	// A load error carries the whole verifier log: the line keeps its first line only,
	// capped, so it stays one line.
	long := "tcp manager init (fexit): verifier error: load program: permission denied:\n" +
		strings.Repeat("0: R1=ctx() R10=fp0\n", 500)
	w := kprobeWarning("fexit route failed: "+long, 12)
	if strings.Contains(w, "\n") || len(w) > 600 {
		t.Errorf("multi-line reason not reduced to one short line (len %d): %q", len(w), w[:min(len(w), 300)])
	}
	if !strings.HasSuffix(w, "Reason: fexit route failed: tcp manager init (fexit): verifier error: load program: permission denied: ...") {
		t.Errorf("reason not cut at its first line: %q", w[:min(len(w), 400)])
	}
	if hookLineKprobe != "tcp module: hooks=kprobe" {
		t.Errorf("kprobe line = %q", hookLineKprobe)
	}
	if hookLineFexit != "tcp module: hooks=fexit (BPF trampoline; no kretprobe return-slot limit)" {
		t.Errorf("fexit line = %q", hookLineFexit)
	}
}

func TestManagerProbesForHookMode(t *testing.T) {
	kprobeFns := []string{fnSendEntry, fnSendRet, fnRecvEntry, fnRecvRet}
	tracingFns := []string{fnSendFentry, fnSendFexit, fnRecvFentry, fnRecvFexit}
	sorted := func(s []string) string {
		c := append([]string(nil), s...)
		sort.Strings(c)
		return strings.Join(c, ",")
	}
	for _, tc := range []struct {
		direction    string
		kprobeWant   []string
		tracingWant  []string // programs attached (and loaded) in fexit mode
		tracingTypes []ebpf.AttachType
	}{
		{DirectionSend, sendSections, []string{fnSendFentry, fnSendFexit}, []ebpf.AttachType{ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit}},
		{DirectionRecv, recvSections, []string{fnRecvFentry, fnRecvFexit}, []ebpf.AttachType{ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit}},
		{DirectionBoth, allSections, tracingFns, []ebpf.AttachType{ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit, ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit}},
	} {
		t.Run(tc.direction, func(t *testing.T) {
			cfg := NewConfig()
			cfg.Direction = tc.direction

			// kprobe mode: the kprobe/kretprobe pair(s), no tracing program loaded.
			p := &Probe{config: cfg, hook: HookKprobe}
			if err := p.setupManager(); err != nil {
				t.Fatal(err)
			}
			if got := probeSections(p.bpfManager); strings.Join(got, ",") != strings.Join(tc.kprobeWant, ",") {
				t.Errorf("kprobe mode sections = %v, want %v", got, tc.kprobeWant)
			}
			if got := excludedFuncs(HookKprobe, cfg); sorted(got) != sorted(tracingFns) {
				t.Errorf("kprobe mode excludes %v, want the tracing programs %v", got, tracingFns)
			}

			// fexit mode: no manager probe at all; the direction's tracing programs
			// are loaded, every kprobe program and the other direction excluded.
			p = &Probe{config: cfg, hook: HookFexit}
			if err := p.setupManager(); err != nil {
				t.Fatal(err)
			}
			if n := len(p.bpfManager.Probes); n != 0 {
				t.Errorf("fexit mode has %d manager probes (%v), want 0", n, probeSections(p.bpfManager))
			}
			var got []string
			for i, tp := range tracingProgs(cfg) {
				got = append(got, tp.fn)
				if tp.attach != tc.tracingTypes[i] {
					t.Errorf("%s attach type = %v, want %v", tp.fn, tp.attach, tc.tracingTypes[i])
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.tracingWant, ",") {
				t.Errorf("fexit mode programs = %v, want %v", got, tc.tracingWant)
			}
			excl := excludedFuncs(HookFexit, cfg)
			for _, fn := range kprobeFns {
				if !contains(excl, fn) {
					t.Errorf("fexit mode does not exclude kprobe program %s", fn)
				}
			}
			for _, fn := range tracingFns {
				if contains(excl, fn) == contains(tc.tracingWant, fn) {
					t.Errorf("fexit mode: %s excluded=%v, want %v", fn, contains(excl, fn), !contains(tc.tracingWant, fn))
				}
			}
		})
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestConfigValidateHook(t *testing.T) {
	if got := NewConfig().Hook; got != HookAuto {
		t.Fatalf("default Hook = %q, want %q", got, HookAuto)
	}
	for _, tc := range []struct {
		hook string
		ok   bool
	}{{HookAuto, true}, {HookKprobe, true}, {HookFexit, true}, {"bogus", false}, {"FEXIT", false}, {"", false}} {
		cfg := NewConfig()
		cfg.Hook = tc.hook
		if err := cfg.Validate(); (err == nil) != tc.ok {
			t.Errorf("Validate(Hook=%q) = %v, want ok=%v", tc.hook, err, tc.ok)
		}
	}
}
