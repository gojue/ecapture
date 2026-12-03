package dstfilter

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseDstHost(t *testing.T) {
	host, port, err := ParseHost("es.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if host != "es.example.com" || port != 443 {
		t.Fatalf("ParseHost = (%q, %d), want (es.example.com, 443)", host, port)
	}
	for _, bad := range []string{"es.example.com", "10.0.0.1:443", "es.example.com:x"} {
		if _, _, err := ParseHost(bad); err == nil {
			t.Errorf("ParseHost(%q) succeeded, want error", bad)
		}
	}
}

func TestNewKeysOnlyAdds(t *testing.T) {
	a := net.ParseIP("10.0.0.1")
	b := net.ParseIP("10.0.0.2")

	aKey, err := ParseDst("10.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	known := map[Key]bool{aKey: true}

	got := newKeys(known, []net.IP{a, b}, 443)
	if len(got) != 1 {
		t.Fatalf("newKeys returned %d keys, want 1: %+v", len(got), got)
	}

	bKey, err := ParseDst("10.0.0.2:443")
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != bKey {
		t.Fatalf("newKeys returned %+v, want %+v", got[0], bKey)
	}
}

// TestHostResolveIterStopsPromptlyOnCancel covers the Close-latency fix: hostResolveIter
// must notice a cancelled ctx between hosts, not just between the periodic goroutine's
// ticks, and a ctx-aware resolve (as the real DNS lookup is, via its own timeout ctx
// derived from this one) must itself be interrupted rather than left to run out its own
// timeout. It uses a resolve callback that blocks on ctx.Done(), standing in for a slow
// or hung lookup, with no eBPF or Probe involved.
func TestHostResolveIterStopsPromptlyOnCancel(t *testing.T) {
	hostPorts := map[string]uint16{
		"a.example.com": 443,
		"b.example.com": 443,
		"c.example.com": 443,
	}

	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	started := make(chan struct{}, 1)
	resolve := func(ctx context.Context, host string, port uint16) {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done() // simulate a lookup that only returns once ctx is cancelled
	}

	done := make(chan struct{})
	go func() {
		hostResolveIter(ctx, hostPorts, resolve)
		close(done)
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("hostResolveIter never called resolve")
	}

	start := time.Now()
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("hostResolveIter did not return within 1s of cancel")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("hostResolveIter took %s to return after cancel, want well under 100ms", elapsed)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("resolve was called %d times, want exactly 1 (the in-flight one; cancellation must stop it short of the other hosts)", n)
	}
}

// TestResolveDstHostStopsPromptlyOnCancel covers the same fix one layer down: a
// (*Filter).resolveDstHost call whose lookup is ctx-aware must return as soon as its
// ctx is cancelled, not wait out ResolveTimeout, since that per-lookup ctx is a
// child of the loop ctx that Stop cancels. f is a bare Filter (its zero-value logger
// is disabled), so the fake lookup returns a nil error on
// cancellation -- empty results, not a failure -- to keep this test from depending on
// a real logger; resolveDstHost's error-logging path is covered separately.
func TestResolveDstHostStopsPromptlyOnCancel(t *testing.T) {
	f := &Filter{}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 1)
	lookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, nil
	}

	done := make(chan struct{})
	go func() {
		f.resolveDstHost(ctx, lookup, "es.example.com")
		close(done)
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("resolveDstHost never called lookup")
	}

	start := time.Now()
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("resolveDstHost did not return within 1s of cancel")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("resolveDstHost took %s to return after cancel, want well under 100ms", elapsed)
	}
}

func TestParseDstFilter(t *testing.T) {
	k, err := ParseDst("240.240.0.16:443")
	if err != nil {
		t.Fatal(err)
	}
	if k.IP != [16]byte{240, 240, 0, 16} || k.Port != 443 {
		t.Fatalf("ipv4 key = %+v", k)
	}
	k, err = ParseDst("[2001:db8::1]:9200")
	if err != nil {
		t.Fatal(err)
	}
	if k.IP[0] != 0x20 || k.IP[1] != 0x01 || k.IP[15] != 1 || k.Port != 9200 {
		t.Fatalf("ipv6 key = %+v", k)
	}
	for _, bad := range []string{"es.example.com:443", "10.0.0.1", "10.0.0.1:99999"} {
		if _, err := ParseDst(bad); err == nil {
			t.Errorf("ParseDst(%q) succeeded, want error", bad)
		}
	}
}
