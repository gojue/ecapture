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

package tcp

import (
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
)

// Hook routes for tcp_sendmsg / tcp_recvmsg (--hook). Both use the same maps
// and emit the same events (kern/tcp_kern.c); only one is attached at a time.
//
// kprobe: a kprobe + kretprobe pair. A kretprobe takes a return slot from a
// host-wide pool at every entry to the function, by any process, and a thread
// blocked in the call holds it until it returns; past the pool size the return
// is skipped silently. gojue/ebpfmanager v0.6.0 attaches with the kernel's
// default pool size, max(10, 2*possible CPUs).
//
// fexit: fentry + fexit programs on a BPF trampoline: no return slots, so no
// such limit. Needs the tracing program type with bpf_get_func_arg and
// bpf_get_func_ret (Linux 5.17), BPF trampolines for the arch (x86-64 5.5,
// arm64 6.0; the feature probes only load programs, so only the attach can
// tell) and kernel BTF.
const (
	HookAuto   = "auto"   // fexit if the kernel supports it, else kprobe (with a warning)
	HookKprobe = "kprobe" // kprobe/kretprobe, no probing
	HookFexit  = "fexit"  // fentry/fexit, or fail
)

// Tracing programs in kern/tcp_kern.c (the fexit route).
const (
	fnSendFentry = "tcp_sendmsg_fentry"
	fnSendFexit  = "tcp_sendmsg_fexit"
	fnRecvFentry = "tcp_recvmsg_fentry"
	fnRecvFexit  = "tcp_recvmsg_fexit"
)

// Names of the kernel features the fexit route needs, as reasons name them.
const (
	featTracing   = "BPF program type tracing"
	featFuncArg   = "helper bpf_get_func_arg for tracing programs"
	featFuncRet   = "helper bpf_get_func_ret for tracing programs"
	featKernelBTF = "kernel BTF"
)

// Log lines that state the route in use (one each, info level; tcap parses them).
const (
	hookLineFexit  = "tcp module: hooks=fexit (BPF trampoline; no kretprobe return-slot limit)"
	hookLineKprobe = "tcp module: hooks=kprobe"
)

// hookFeature is one kernel feature probe of the fexit route.
type hookFeature struct {
	name  string
	probe func() error
}

// fexitFeatures returns the probes of the running kernel, in the order they are
// checked (the first failure is the reason given). Kernel BTF comes first: the
// helper probes attach to tcp_sendmsg by its BTF id, so without BTF they would
// fail too and the reason would name the helper instead of the BTF.
func fexitFeatures() []hookFeature {
	return []hookFeature{
		{featKernelBTF, func() error { _, err := btf.LoadKernelSpec(); return err }},
		{featTracing, func() error { return features.HaveProgramType(ebpf.Tracing) }},
		{featFuncArg, func() error { return probeTracingHelper(asm.FnGetFuncArg) }},
		{featFuncRet, func() error { return probeTracingHelper(asm.FnGetFuncRet) }},
	}
}

// probeTracingHelper loads (never attaches) a minimal fexit program on
// tcp_sendmsg that calls helper (bpf_get_func_arg or bpf_get_func_ret) with
// valid arguments; nil means the kernel has the helper for tracing programs.
// cilium/ebpf v0.22.0's features.HaveProgramHelper has no probe for the Tracing
// type ("no feature probe for Tracing/..."), so this does the same thing by hand.
func probeTracingHelper(helper asm.BuiltinFunc) error {
	insns := asm.Instructions{
		// *(u64 *)(fp - 8) = 0: the helper's out argument, initialised so the
		// verifier accepts it on every kernel (r1 is ctx).
		asm.Mov.Imm(asm.R0, 0),
		asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
	}
	if helper == asm.FnGetFuncArg {
		// bpf_get_func_arg(ctx, 0, fp - 8)
		insns = append(insns,
			asm.Mov.Imm(asm.R2, 0),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -8))
	} else {
		// bpf_get_func_ret(ctx, fp - 8)
		insns = append(insns,
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8))
	}
	insns = append(insns, helper.Call(), asm.Mov.Imm(asm.R0, 0), asm.Return())
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.Tracing,
		AttachType:   ebpf.AttachTraceFExit,
		AttachTo:     attachSend,
		Instructions: insns,
		License:      "GPL",
	})
	if err != nil {
		return fmt.Errorf("load a fexit/%s program calling %v: %w", attachSend, helper, err)
	}
	return prog.Close()
}

// hookChoice is the route selectHookMode picked.
type hookChoice struct {
	mode   string // HookFexit or HookKprobe
	reason string // why the kprobe route is used; empty for fexit
}

// selectHookMode picks the route for requested (Config.Hook) from the feature
// probes: kprobe without probing for "kprobe"; fexit when every probe passes;
// otherwise kprobe with the first failure as the reason ("auto") or an error
// ("fexit"). An attach failure of the fexit route is handled by the caller.
func selectHookMode(requested string, feats []hookFeature) (hookChoice, error) {
	switch requested {
	case HookKprobe:
		return hookChoice{mode: HookKprobe, reason: "--hook kprobe"}, nil
	case HookAuto, HookFexit:
	default:
		return hookChoice{}, fmt.Errorf("invalid --hook %q", requested)
	}
	for _, f := range feats {
		if err := f.probe(); err != nil {
			if requested == HookFexit {
				return hookChoice{}, fmt.Errorf("--hook fexit: %s unavailable: %w", f.name, err)
			}
			return hookChoice{mode: HookKprobe, reason: fmt.Sprintf("%s unavailable: %v", f.name, err)}, nil
		}
	}
	return hookChoice{mode: HookFexit}, nil
}

// kretprobeSlots is the kernel's default kretprobe maxactive,
// max(10, 2*num_possible_cpus()). ncpu is runtime.NumCPU() (the CPUs this
// process may run on), so the value can be lower than the kernel's when the
// possible CPUs exceed the online ones (hotplug) or the process is pinned.
func kretprobeSlots(ncpu int) int {
	return max(10, 2*ncpu)
}

// maxReasonLen caps the reason in kprobeWarning.
const maxReasonLen = 300

// kprobeWarning is the line logged after hookLineKprobe. It stays one line: a
// reason from a load error (which carries the whole verifier log; the fallback
// logs it in full first) is cut at its first line and capped, marked " ...".
func kprobeWarning(reason string, ncpu int) string {
	cut := false
	if i := strings.IndexByte(reason, '\n'); i >= 0 {
		reason, cut = strings.TrimRight(reason[:i], " "), true
	}
	if len(reason) > maxReasonLen {
		reason, cut = reason[:maxReasonLen], true
	}
	if cut {
		reason += " ..."
	}
	return fmt.Sprintf("tcp module: WARNING: kretprobe return slots are limited to max(10, 2*CPUs)=%d "+
		"for the whole host; threads blocked in tcp_recvmsg or tcp_sendmsg in any cgroup consume them "+
		"and missed returns are dropped silently (traffic-capture docs/issues/0004). Reason: %s",
		kretprobeSlots(ncpu), reason)
}

// tracingProg is one fexit-route program and how it attaches.
type tracingProg struct {
	fn     string
	attach ebpf.AttachType
}

// tracingProgs returns the tracing programs of cfg's direction, entry first.
func tracingProgs(cfg *Config) []tracingProg {
	var ps []tracingProg
	if cfg.CaptureSend() {
		ps = append(ps,
			tracingProg{fnSendFentry, ebpf.AttachTraceFEntry},
			tracingProg{fnSendFexit, ebpf.AttachTraceFExit})
	}
	if cfg.CaptureRecv() {
		ps = append(ps,
			tracingProg{fnRecvFentry, ebpf.AttachTraceFEntry},
			tracingProg{fnRecvFexit, ebpf.AttachTraceFExit})
	}
	return ps
}

// excludedFuncs returns the programs the manager must not load in mode. The
// manager loads every program left in the object, so in kprobe mode the tracing
// programs are excluded (they fail to load on kernels without the tracing type
// or BTF); in fexit mode the kprobe programs and the other direction's tracing
// programs are (each tracing program is a full verifier pass and an attach
// target lookup).
func excludedFuncs(mode string, cfg *Config) []string {
	if mode != HookFexit {
		return []string{fnSendFentry, fnSendFexit, fnRecvFentry, fnRecvFexit}
	}
	ex := []string{fnSendEntry, fnSendRet, fnRecvEntry, fnRecvRet}
	if !cfg.CaptureSend() {
		ex = append(ex, fnSendFentry, fnSendFexit)
	}
	if !cfg.CaptureRecv() {
		ex = append(ex, fnRecvFentry, fnRecvFexit)
	}
	return ex
}
