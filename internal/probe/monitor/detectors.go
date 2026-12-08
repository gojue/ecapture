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

package monitor

import (
	stderrors "errors"
	"fmt"

	"github.com/gojue/ecapture/v2/internal/probe/gotls"
	"github.com/gojue/ecapture/v2/internal/probe/openssl"
)

// detection is the per-file result of inspecting a TLS library or binary. It
// carries no path: the same file is reached through a different path from
// each process, so the attach path is resolved per process.
type detection struct {
	Engine  string
	Asset   string
	Version string
	Hooks   []HookSpec
}

// detectEntry is one detectCache value: a positive detection, a negative
// (nil d, nil err) or a cached error.
type detectEntry struct {
	d   *detection
	err error
}

// detectFunc inspects the file at path. ok=false with a nil error means the
// file has no usable keylog hooks.
type detectFunc func(path string) (*detection, bool, error)

// detectorFor returns the detector for a stack, or nil for an unknown stack.
func detectorFor(stack Stack) detectFunc {
	switch stack {
	case StackOpenSSL:
		return detectOpenSSL
	case StackGo:
		return detectGoTLS
	}
	return nil
}

// stackSource is the mapped file a stack is detected from and attached to.
type stackSource struct {
	path    string // path inside the process mount namespace
	id      fileID // maps identity
	deleted bool
}

// sourceFor returns the file that implements stack in pi: the mapped library
// for OpenSSL, the executable for Go.
func sourceFor(stack Stack, pi ProcInfo) (stackSource, bool) {
	var lib string
	switch stack {
	case StackOpenSSL:
		lib = "libssl.so"
	case StackGo:
		if pi.Exe == "" {
			return stackSource{}, false
		}
		return stackSource{path: pi.Exe, id: pi.ExeID, deleted: pi.ExeDeleted}, true
	default:
		return stackSource{}, false
	}
	m, ok := pi.findLib(lib)
	if !ok {
		return stackSource{}, false
	}
	return stackSource{path: m.Path, id: m.ID, deleted: m.Deleted}, true
}

// detectKey is the detectCache key: the stack and the file identity. It does
// not depend on the pid or on the path, so every process mapping the same
// file shares one entry and same-path files in other containers do not.
func detectKey(stack Stack, id fileID) string {
	return string(stack) + "|" + id.String()
}

// detect returns the cached or fresh detection for src. path is the resolved
// attach path when the detection was computed now, or "" on a cache hit (the
// caller resolves it per process only if it still needs to attach). A nil
// detection with a nil error means nothing to attach.
func (p *Probe) detect(stack Stack, src stackSource, pi ProcInfo) (*detection, string, error) {
	if src.id.IsZero() {
		return nil, "", nil
	}
	key := detectKey(stack, src.id)
	if e, ok := p.detectCache.get(key); ok {
		return e.d, "", e.err
	}
	path, err := p.targetPath(pi, src)
	if err != nil {
		if stderrors.Is(err, errStaleMapping) {
			p.logStale(stack, src, pi)
			return nil, "", nil
		}
		// Path resolution failures are specific to this process (it may have
		// exited), not to the file, so they are not cached.
		return nil, "", err
	}
	fn := p.detectFn(stack)
	if fn == nil {
		return nil, "", nil
	}
	d, ok, err := fn(path)
	switch {
	case err != nil:
		p.detectCache.put(key, detectEntry{err: err}, detectErrorTTL)
		return nil, "", err
	case !ok || d == nil:
		p.detectCache.put(key, detectEntry{}, detectNegativeTTL)
		return nil, "", nil
	default:
		// Positive results do not expire: the attached uprobe pins the
		// inode. They are dropped when the attachment is purged.
		p.detectCache.put(key, detectEntry{d: d}, 0)
		return d, path, nil
	}
}

// targetPath resolves the attach path for src in pi, logging an
// st_ino/maps-inode mismatch (overlayfs xino) at debug level.
func (p *Probe) targetPath(pi ProcInfo, src stackSource) (string, error) {
	resolved, rootID, err := p.fs.resolveTargetPath(pi, src.path, src.id, src.deleted)
	if err != nil {
		return "", err
	}
	if rootID.Ino != src.id.Ino {
		p.log().Debug().Str("path", src.path).Str("id", src.id.String()).Uint64("st_ino", rootID.Ino).
			Msg("monitor: stat inode differs from mapped inode (overlayfs xino?)")
	}
	return resolved, nil
}

func (p *Probe) logStale(stack Stack, src stackSource, pi ProcInfo) {
	p.log().Info().Int("pid", pi.Pid).Str("comm", pi.Comm).Str("stack", string(stack)).
		Str("path", src.path).Str("id", src.id.String()).
		Msg("monitor: mapped file replaced on disk, skipping live process")
}

// detectOpenSSL resolves the asset and keylog hooks for a libssl.so.
func detectOpenSSL(path string) (*detection, bool, error) {
	info, err := openssl.DetectKeylogLibrary(path)
	if err != nil {
		return nil, false, err
	}
	hooks := opensslHooks(info)
	if len(hooks) == 0 {
		return nil, false, fmt.Errorf("no OpenSSL keylog hooks resolved for %s", path)
	}
	return &detection{
		Engine:  string(StackOpenSSL),
		Asset:   info.Asset,
		Version: info.Version,
		Hooks:   hooks,
	}, true, nil
}

// opensslHooks mirrors the tls module's keylog mode (setupManagerKeyLog):
// BoringSSL's ssl_log_secret when its offset is known, otherwise the
// SSL_do_handshake entry/return pair for BoringSSL, and the master-key probe
// on each MasterHookFuncs symbol for OpenSSL.
func opensslHooks(info *openssl.KeylogLibrary) []HookSpec {
	var hooks []HookSpec
	switch {
	case info.IsBoringSSL && info.BoringSSLKeylogAddr != 0:
		hooks = append(hooks, HookSpec{Section: "uprobe/bssl_keylog", FuncName: "uprobe_bssl_keylog", Address: info.BoringSSLKeylogAddr})
	case info.IsBoringSSL:
		for _, sym := range info.Hooks {
			hooks = append(hooks,
				HookSpec{Section: "uprobe/bssl_do_handshake", FuncName: "uprobe_bssl_do_handshake", Symbol: sym},
				HookSpec{Section: "uretprobe/bssl_do_handshake", FuncName: "uretprobe_bssl_do_handshake", Symbol: sym, Ret: true})
		}
	default:
		for _, sym := range info.Hooks {
			hooks = append(hooks, HookSpec{Section: "uprobe/SSL_write_key", FuncName: "probe_ssl_master_key", Symbol: sym})
		}
	}
	return hooks
}

func detectGoTLS(path string) (*detection, bool, error) {
	addr, registerABI, err := gotls.DetectKeylogAddr(path)
	if err != nil {
		return nil, false, err
	}
	section := "uprobe/gotls_mastersecret_stack"
	fn := "gotls_mastersecret_stack"
	if registerABI {
		section = "uprobe/gotls_mastersecret_register"
		fn = "gotls_mastersecret_register"
	}
	return &detection{
		Engine: string(StackGo),
		Asset:  "gotls_kern.o",
		Hooks:  []HookSpec{{Section: section, FuncName: fn, Address: addr}},
	}, true, nil
}
