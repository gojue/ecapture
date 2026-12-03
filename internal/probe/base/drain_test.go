package base

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/domain"
)

// flushReader is a reader whose Flush makes its read loop drain and return, like a
// perf.Reader's Flush (pending records, then ErrFlushed).
type flushReader struct {
	flushed chan struct{}
}

func (f *flushReader) Flush() error { close(f.flushed); return nil }
func (f *flushReader) Close() error { return nil }

// TestCloseDrainsReadersBeforeCancel: on shutdown the records already in the perf
// rings must still be read and dispatched. Close used to cancel the probe context and
// close the readers straight away, so the read loops returned with whatever the rings
// still held unread -- the last moments of traffic before every capture stop.
func TestCloseDrainsReadersBeforeCancel(t *testing.T) {
	probe := NewBaseProbe("test-probe")
	if err := probe.Initialize(context.Background(), config.NewBaseConfig()); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	rd := &flushReader{flushed: make(chan struct{})}
	probe.TrackReader(rd)
	drainedFirst := make(chan bool, 1)
	probe.GoReaderLoop(func() {
		select {
		case <-rd.flushed:
			drainedFirst <- probe.Context().Err() == nil
		case <-probe.Context().Done():
			drainedFirst <- false
		}
	})

	if err := probe.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	select {
	case ok := <-drainedFirst:
		if !ok {
			t.Fatal("Close cancelled the read loop before letting it drain the reader")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read loop never finished")
	}
}

// fakeRecordReader holds records already in the "ring"; once a deadline is set (or
// Flush is called) and they are all read, it reports os.ErrDeadlineExceeded (or
// perf.ErrFlushed), like a perf.Reader.
type fakeRecordReader struct {
	mu       sync.Mutex
	records  [][]byte
	deadline bool
	flushed  bool
}

func (r *fakeRecordReader) Read() (perf.Record, error) {
	for {
		r.mu.Lock()
		if len(r.records) > 0 {
			rec := perf.Record{RawSample: r.records[0]}
			r.records = r.records[1:]
			r.mu.Unlock()
			return rec, nil
		}
		dl, fl := r.deadline, r.flushed
		r.mu.Unlock()
		if fl {
			return perf.Record{}, perf.ErrFlushed
		}
		if dl {
			return perf.Record{}, os.ErrDeadlineExceeded
		}
		time.Sleep(time.Millisecond)
	}
}

func (r *fakeRecordReader) SetDeadline(time.Time) {
	r.mu.Lock()
	r.deadline = true
	r.mu.Unlock()
}

type monoDecoder struct{}

func (monoDecoder) Decode(_ *ebpf.Map, data []byte) (domain.Event, error) {
	return ev(uint64(data[0]), data[0]), nil
}
func (monoDecoder) GetDecoder(_ *ebpf.Map) (domain.Event, bool) { return ev(0, 0), true }

type countingDispatcher struct {
	mu sync.Mutex
	n  int
}

func (d *countingDispatcher) Register(domain.EventHandler) error { return nil }
func (d *countingDispatcher) Unregister(string) error            { return nil }
func (d *countingDispatcher) Close() error                       { return nil }
func (d *countingDispatcher) Dispatch(domain.Event) error {
	d.mu.Lock()
	d.n++
	d.mu.Unlock()
	return nil
}

// TestReadLoopsDrainAfterCancel: ecapture's shutdown cancels the probe context before
// it calls Close (cli/cmd/root.go probeGeneration.close), so a read loop that is busy
// working through a backlog sees the cancellation first. It must still read and
// dispatch every record its reader already holds, not return with them unread (the
// last request on a connection then never reached tcap, uncounted).
func TestReadLoopsDrainAfterCancel(t *testing.T) {
	for name, loop := range map[string]func(*BaseProbe, perfRecordReader){
		"perfEventLoop":        func(p *BaseProbe, rd perfRecordReader) { p.perfEventLoop(rd, nil, monoDecoder{}) },
		"perfEventLoopOrdered": func(p *BaseProbe, rd perfRecordReader) { p.perfEventLoopOrdered(rd, nil, monoDecoder{}, 1000) },
	} {
		t.Run(name, func(t *testing.T) {
			probe := NewBaseProbe("test-probe")
			if err := probe.Initialize(context.Background(), config.NewBaseConfig()); err != nil {
				t.Fatalf("Initialize() error = %v", err)
			}
			disp := &countingDispatcher{}
			probe.dispatcher = disp
			rd := &fakeRecordReader{}
			for i := 1; i <= 5; i++ {
				rd.records = append(rd.records, []byte{byte(i)})
			}
			probe.cancel(context.Canceled) // shutdown: cancel first
			done := make(chan struct{})
			go func() { loop(probe, rd); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("read loop did not return")
			}
			if disp.n != 5 {
				t.Fatalf("dispatched %d of the 5 records the reader held", disp.n)
			}
		})
	}
}
