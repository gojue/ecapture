// Copyright 2024 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package base

import (
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/logger"
)

type fakePerfEvent struct {
	mono    uint64
	payload byte
}

func (e *fakePerfEvent) DecodeFromBytes(_ []byte) error { return nil }
func (e *fakePerfEvent) String() string                 { return string(e.payload) }
func (e *fakePerfEvent) StringHex() string              { return fmt.Sprintf("%x", e.payload) }
func (e *fakePerfEvent) Clone() domain.Event            { return &fakePerfEvent{} }
func (e *fakePerfEvent) Type() domain.EventType         { return domain.EventTypeOutput }
func (e *fakePerfEvent) UUID() string                   { return string(e.payload) }
func (e *fakePerfEvent) Validate() error                { return nil }
func (e *fakePerfEvent) PerfMonoNs() uint64             { return e.mono }

type fakePlainEvent struct{}

func (e *fakePlainEvent) DecodeFromBytes(_ []byte) error { return nil }
func (e *fakePlainEvent) String() string                 { return "plain" }
func (e *fakePlainEvent) StringHex() string              { return "plain" }
func (e *fakePlainEvent) Clone() domain.Event            { return &fakePlainEvent{} }
func (e *fakePlainEvent) Type() domain.EventType         { return domain.EventTypeOutput }
func (e *fakePlainEvent) UUID() string                   { return "plain" }
func (e *fakePlainEvent) Validate() error                { return nil }

type fakeDecoder struct {
	prototype domain.Event
	ok        bool
}

func (d fakeDecoder) Decode(_ *ebpf.Map, _ []byte) (domain.Event, error) {
	return d.prototype, nil
}

func (d fakeDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return d.prototype, d.ok
}

func ev(mono uint64, payload byte) *fakePerfEvent {
	return &fakePerfEvent{mono: mono, payload: payload}
}

func TestPerfLagReorder_flushByLag_ordersWithinCutoff(t *testing.T) {
	r := newPerfLagReorder(10)
	_ = r.push(ev(100, 'b'))
	out := r.push(ev(50, 'a'))
	if len(out) != 1 {
		t.Fatalf("want 1 flushed (older mono), got %d", len(out))
	}
	if out[0].(*fakePerfEvent).payload != 'a' {
		t.Fatalf("expected payload a, got %q", out[0].String())
	}
	out = r.push(ev(120, 'c'))
	if len(out) != 1 || out[0].(*fakePerfEvent).payload != 'b' {
		t.Fatalf("expected b flush, got %v", out)
	}
	rest := r.flushAll()
	if len(rest) != 1 || rest[0].(*fakePerfEvent).payload != 'c' {
		t.Fatalf("remainder: %+v", rest)
	}
}

func TestPerfLagReorder_flushAll_ordersRemainder(t *testing.T) {
	r := newPerfLagReorder(100)
	_ = r.push(ev(30, 'c'))
	_ = r.push(ev(10, 'a'))
	_ = r.push(ev(20, 'b'))

	out := r.flushAll()
	if got := string([]byte{
		out[0].(*fakePerfEvent).payload,
		out[1].(*fakePerfEvent).payload,
		out[2].(*fakePerfEvent).payload,
	}); got != "abc" {
		t.Fatalf("flushAll order = %q, want abc", got)
	}
}

func TestBaseProbe_decoderSupportsPerfReorder(t *testing.T) {
	tests := []struct {
		name        string
		decoder     domain.EventDecoder
		wantEnabled bool
	}{
		{
			name:        "mono event",
			decoder:     fakeDecoder{prototype: ev(1, 'x'), ok: true},
			wantEnabled: true,
		},
		{
			name:        "plain event",
			decoder:     fakeDecoder{prototype: &fakePlainEvent{}, ok: true},
			wantEnabled: false,
		},
		{
			name:        "missing decoder prototype",
			decoder:     fakeDecoder{prototype: nil, ok: false},
			wantEnabled: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &BaseProbe{}
			enabled := p.decoderSupportsPerfReorder(nil, tt.decoder)
			if enabled != tt.wantEnabled {
				t.Fatalf("enabled = %v, want %v", enabled, tt.wantEnabled)
			}
		})
	}
}

func TestBaseConfig_GetPerfReorder(t *testing.T) {
	cfg := &config.BaseConfig{
		PerCpuMapSize:    config.DefaultMapSizePerCpu,
		PerfReorder:      true,
		PerfReorderLagMs: 20,
		ByteCodeFileMode: config.ByteCodeFileAll,
		BtfMode:          config.BTFModeAutoDetect,
	}

	enabled, lagNs := cfg.GetPerfReorder()
	if !enabled {
		t.Fatal("GetPerfReorder enabled = false, want true")
	}
	if lagNs != 20_000_000 {
		t.Fatalf("GetPerfReorder lagNs = %d, want 20000000", lagNs)
	}

	cfg.PerfReorder = false
	enabled, lagNs = cfg.GetPerfReorder()
	if enabled || lagNs != 0 {
		t.Fatalf("GetPerfReorder disabled = (%v, %d), want (false, 0)", enabled, lagNs)
	}
}

func TestPerfLagReorderPendingAndFlushAll(t *testing.T) {
	r := newPerfLagReorder(100)
	if r.pending() != 0 {
		t.Fatalf("pending = %d, want 0", r.pending())
	}
	r.push(ev(50, 'b'))
	r.push(ev(10, 'a'))
	if r.pending() != 2 {
		t.Fatalf("pending = %d, want 2", r.pending())
	}
	out := r.flushAll()
	if len(out) != 2 || out[0].UUID() != "a" || out[1].UUID() != "b" {
		t.Fatalf("flushAll order wrong: %v", out)
	}
	if r.pending() != 0 {
		t.Fatalf("pending after flush = %d, want 0", r.pending())
	}
}

func TestNextReadDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	if got := nextReadDeadline(0, 10_000_000, now); !got.IsZero() {
		t.Fatalf("no pending: want zero deadline, got %v", got)
	}
	want := now.Add(10 * time.Millisecond)
	if got := nextReadDeadline(3, 10_000_000, now); !got.Equal(want) {
		t.Fatalf("pending: got %v, want %v", got, want)
	}
}

func TestIsReadTimeout(t *testing.T) {
	if !isReadTimeout(os.ErrDeadlineExceeded) {
		t.Fatal("ErrDeadlineExceeded should be a timeout")
	}
	if !isReadTimeout(fmt.Errorf("wrap: %w", os.ErrDeadlineExceeded)) {
		t.Fatal("wrapped ErrDeadlineExceeded should be a timeout")
	}
	if isReadTimeout(io.EOF) || isReadTimeout(nil) || isReadTimeout(perf.ErrClosed) {
		t.Fatal("non-timeout errors must not match")
	}
}

// scriptedRead is one step of a scriptedPerfReader: check runs before the
// step's result is returned and sees the deadline armed for this Read.
type scriptedRead struct {
	check  func(deadline time.Time)
	sample []byte
	err    error
}

type scriptedPerfReader struct {
	t        *testing.T
	steps    []scriptedRead
	deadline time.Time
}

func (r *scriptedPerfReader) SetDeadline(d time.Time) { r.deadline = d }

func (r *scriptedPerfReader) Read() (perf.Record, error) {
	if len(r.steps) == 0 {
		r.t.Fatal("perf reader read past the end of the script")
	}
	step := r.steps[0]
	r.steps = r.steps[1:]
	if step.check != nil {
		step.check(r.deadline)
	}
	if step.err != nil {
		return perf.Record{}, step.err
	}
	return perf.Record{RawSample: step.sample}, nil
}

// sampleDecoder decodes a two-byte sample as {mono, payload}.
type sampleDecoder struct{}

func (sampleDecoder) Decode(_ *ebpf.Map, b []byte) (domain.Event, error) {
	return ev(uint64(b[0]), b[1]), nil
}

func (sampleDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) {
	return &fakePerfEvent{}, true
}

type recordingDispatcher struct{ got []string }

func (d *recordingDispatcher) Register(domain.EventHandler) error { return nil }
func (d *recordingDispatcher) Unregister(string) error            { return nil }
func (d *recordingDispatcher) Close() error                       { return nil }
func (d *recordingDispatcher) Dispatch(e domain.Event) error {
	d.got = append(d.got, e.UUID())
	return nil
}

func newOrderedLoopProbe(d domain.EventDispatcher) *BaseProbe {
	p := NewBaseProbe("reorder-test")
	p.ctx = context.Background()
	p.logger = logger.New(io.Discard, false)
	p.SetDispatcher(d)
	return p
}

func TestPerfEventLoopOrdered_FlushesOnIdleTimeout(t *testing.T) {
	const lagNs = uint64(time.Hour) // never released by lag alone
	d := &recordingDispatcher{}
	rd := &scriptedPerfReader{t: t}
	rd.steps = []scriptedRead{
		{check: func(dl time.Time) {
			if !dl.IsZero() {
				t.Errorf("empty buffer: deadline %v, want none", dl)
			}
		}, sample: []byte{20, 'b'}},
		{sample: []byte{10, 'a'}},
		{check: func(dl time.Time) {
			if dl.IsZero() {
				t.Error("events pending: want a read deadline")
			}
			if len(d.got) != 0 {
				t.Errorf("dispatched before the lag window: %v", d.got)
			}
		}, err: fmt.Errorf("poll: %w", os.ErrDeadlineExceeded)},
		{check: func(dl time.Time) {
			if got := fmt.Sprint(d.got); got != "[a b]" {
				t.Errorf("after idle timeout dispatched %s, want [a b]", got)
			}
			if !dl.IsZero() {
				t.Errorf("buffer drained: deadline %v, want none", dl)
			}
		}, err: perf.ErrClosed},
	}
	newOrderedLoopProbe(d).perfEventLoopOrdered(rd, nil, sampleDecoder{}, lagNs)
	if got := fmt.Sprint(d.got); got != "[a b]" {
		t.Fatalf("dispatched %s, want [a b] exactly once", got)
	}
}

func TestPerfEventLoopOrdered_FlushesPendingOnShutdown(t *testing.T) {
	const lagNs = uint64(time.Hour)
	d := &recordingDispatcher{}
	rd := &scriptedPerfReader{t: t, steps: []scriptedRead{
		{sample: []byte{30, 'c'}},
		{sample: []byte{10, 'a'}},
		{sample: []byte{20, 'b'}},
		{check: func(time.Time) {
			if len(d.got) != 0 {
				t.Errorf("dispatched before shutdown: %v", d.got)
			}
		}, err: perf.ErrClosed},
	}}
	newOrderedLoopProbe(d).perfEventLoopOrdered(rd, nil, sampleDecoder{}, lagNs)
	if got := fmt.Sprint(d.got); got != "[a b c]" {
		t.Fatalf("shutdown flush dispatched %s, want [a b c]", got)
	}
}
