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
	"bytes"
	stderrors "errors"
	"fmt"
	"io"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	manager "github.com/gojue/ebpfmanager"

	"github.com/gojue/ecapture/v2/assets"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/logger"
)

type engineKey struct {
	engine string
	asset  string
}

// attachment is the set of uprobe links one target file holds on an engine.
// Links are kept as io.Closer: link.Link has an unexported method and cannot
// be faked in tests, and closing is all the engine needs.
type attachment struct {
	path   string
	links  []io.Closer
	missed int // consecutive rescans in which no live process mapped the file
}

// loadedEngine owns one loaded eBPF object (one asset) and the uprobe links
// attached to it. Multiple links share the same loaded program.
type loadedEngine struct {
	key      engineKey
	probe    *Probe
	mgr      *manager.Manager
	mapName  string
	decoder  domain.EventDecoder
	programs map[string]*ebpf.Program
	mu       sync.Mutex
	attached map[fileID]*attachment
}

var (
	// errNoIdentity rejects a target without a (dev, ino) identity: without
	// it the attachment can be neither deduplicated nor purged.
	errNoIdentity = stderrors.New("monitor: target has no file identity")
	// errNoHooksAttached reports that none of a target's hooks produced a
	// link; the target is left unmarked so a later discovery retries it.
	errNoHooksAttached = stderrors.New("monitor: no hooks attached")
)

// log returns the owning probe's logger, never nil.
func (e *loadedEngine) log() *logger.Logger {
	if e == nil {
		return discardLogger
	}
	return e.probe.log()
}

func (p *Probe) ensureEngine(t Target) (*loadedEngine, error) {
	key := engineKey{engine: t.Engine, asset: t.Asset}
	if e, ok := p.engines[key]; ok {
		return e, nil
	}
	e := &loadedEngine{
		key:      key,
		probe:    p,
		programs: make(map[string]*ebpf.Program),
		attached: make(map[fileID]*attachment),
	}
	if err := e.load(t); err != nil {
		e.close()
		return nil, err
	}
	p.engines[key] = e
	return e, nil
}

func (e *loadedEngine) load(t Target) error {
	bpfFileName, err := e.probe.SelectBytecode("bytecode/" + t.Asset)
	if err != nil {
		return err
	}
	buf, err := assets.Asset(bpfFileName)
	if err != nil {
		return err
	}
	mapName, decoder, ok := engineMapDecoder(t.Engine)
	if !ok {
		return fmt.Errorf("monitor: unknown engine %q", t.Engine)
	}
	e.mapName = mapName
	e.decoder = decoder

	// No probes: InitWithOptions still loads the whole collection (programs and
	// maps) and applies the constant editors (pid/uid filters). We attach
	// the uprobes ourselves with link.Uprobe so many targets share one program.
	e.mgr = &manager.Manager{
		Maps: []*manager.Map{{Name: mapName}},
	}
	if err := e.mgr.InitWithOptions(bytes.NewReader(buf), e.probe.getManagerOptions()); err != nil {
		// The manager has no collection; Stop would panic. Clear it.
		e.mgr = nil
		return fmt.Errorf("monitor: load %s: %w", t.Asset, err)
	}

	em, found, err := e.mgr.GetMap(mapName)
	if err != nil || !found {
		return fmt.Errorf("monitor: map %s not found in %s", mapName, t.Asset)
	}

	for _, h := range t.Hooks {
		if _, ok := e.programs[h.FuncName]; ok {
			continue
		}
		progs, found, err := e.mgr.GetProgram(manager.ProbeIdentificationPair{EbpfFuncName: h.FuncName})
		if err != nil || !found || len(progs) == 0 || progs[0] == nil {
			return fmt.Errorf("monitor: program %s not found in %s", h.FuncName, t.Asset)
		}
		e.programs[h.FuncName] = progs[0]
	}

	if err := e.probe.StartPerfEventReaderWithSize(em, decoder, e.probe.config.enginePerCpuMapSize()); err != nil {
		return fmt.Errorf("monitor: reader for %s: %w", mapName, err)
	}

	e.log().Info().
		Str("engine", t.Engine).
		Str("asset", t.Asset).
		Str("map", mapName).
		Int("programs", len(e.programs)).
		Msg("monitor engine loaded")
	return nil
}

// isAttached reports whether id already holds links on this engine.
func (e *loadedEngine) isAttached(id fileID) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.attached[id]
	return ok
}

// touch records that a live process still maps id.
func (e *loadedEngine) touch(id fileID) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if a, ok := e.attached[id]; ok {
		a.missed = 0
	}
}

func (e *loadedEngine) attach(t Target) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t.ID.IsZero() {
		return errNoIdentity
	}
	if a, ok := e.attached[t.ID]; ok {
		a.missed = 0
		return nil
	}
	ex, err := link.OpenExecutable(t.Path)
	if err != nil {
		return err
	}
	var added []io.Closer
	for _, h := range t.Hooks {
		prog := e.programs[h.FuncName]
		if prog == nil {
			e.log().Warn().Str("func", h.FuncName).Msg("monitor: hook program missing, skipping")
			continue
		}
		opts := &link.UprobeOptions{Address: h.Address}
		var lnk link.Link
		if h.Ret {
			lnk, err = ex.Uretprobe(h.Symbol, prog, opts)
		} else {
			lnk, err = ex.Uprobe(h.Symbol, prog, opts)
		}
		if err != nil {
			// Roll back the links already added for this target so a retry does
			// not duplicate them.
			closeAll(added)
			return fmt.Errorf("monitor: attach %s (%s): %w", h.FuncName, t.Path, err)
		}
		added = append(added, lnk)
	}
	if len(added) == 0 {
		// Leave the target unmarked so a later discovery can retry it.
		return fmt.Errorf("%w for %s", errNoHooksAttached, t.Path)
	}
	e.attached[t.ID] = &attachment{path: t.Path, links: added}
	e.log().Info().
		Str("engine", t.Engine).
		Str("path", t.Path).
		Str("id", t.ID.String()).
		Str("version", t.Version).
		Int("hooks", len(added)).
		Msg("monitor target attached")
	return nil
}

// purge closes the links of attachments whose identity has been absent from
// alive for grace consecutive calls and returns their identities. Identities
// present in alive have their miss counter reset.
func (e *loadedEngine) purge(alive map[fileID]struct{}, grace int) []fileID {
	e.mu.Lock()
	defer e.mu.Unlock()
	var purged []fileID
	for id, a := range e.attached {
		if _, ok := alive[id]; ok {
			a.missed = 0
			continue
		}
		a.missed++
		if a.missed < grace {
			continue
		}
		closeAll(a.links)
		delete(e.attached, id)
		purged = append(purged, id)
		e.log().Info().
			Str("engine", e.key.engine).
			Str("path", a.path).
			Str("id", id.String()).
			Msg("monitor target purged")
	}
	return purged
}

func closeAll(cs []io.Closer) {
	for _, c := range cs {
		_ = c.Close()
	}
}

func (e *loadedEngine) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, a := range e.attached {
		closeAll(a.links)
		delete(e.attached, id)
	}
	if e.mgr != nil {
		_ = e.mgr.Stop(manager.CleanAll)
	}
}
