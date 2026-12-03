package gotls

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/gojue/ecapture/v2/internal/probe/dstfilter"
)

// TestGoTLSStillAddsDstFilterLogs checks that, after the --dst/--dst-host filter moved
// into internal/probe/dstfilter, the gotls probe's filter still logs the same
// "dst filter"/"dst-host" message text it logged before the move (tcap matches on it).
// The expected string is copied from the pre-move gotls_probe.go, not from dstfilter.
//
// It stops at the Populate level, calling it the way Start does: Start itself needs
// eBPF (InitWithOptions/GetMap), and the probe's real logger is only set by
// BaseProbe.Initialize, which needs a Go ELF to validate the config, so neither runs
// on a non-Linux dev machine. resolveAndAddDstHost hardcodes net.DefaultResolver, so
// there is no fake-resolver injection point either; an unresolvable name exercises
// the warn path instead. No map Put happens on that path, so a nil map is safe.
func TestGoTLSStillAddsDstFilterLogs(t *testing.T) {
	var buf bytes.Buffer
	cfg := NewConfig()
	cfg.DstHosts = []string{"nonexistent.invalid:443"}
	p := &Probe{config: cfg, dst: dstfilter.New(zerolog.New(&buf))}

	ctx, cancel := context.WithTimeout(context.Background(), 2*dstfilter.ResolveTimeout)
	defer cancel()
	hostPorts, known, err := p.dst.Populate(ctx, nil, p.config.DstFilters, p.config.DstHosts)
	if err != nil {
		t.Fatalf("Populate: %v", err)
	}
	if port, ok := hostPorts["nonexistent.invalid"]; !ok || port != 443 || len(hostPorts) != 1 {
		t.Fatalf("hostPorts = %v, want map[nonexistent.invalid:443]", hostPorts)
	}
	if len(known) != 0 {
		t.Fatalf("known = %v, want empty (nothing resolved)", known)
	}

	out := buf.String()
	for _, want := range []string{"dst-host resolve failed", "nonexistent.invalid"} {
		if !strings.Contains(out, want) {
			t.Errorf("probe log output missing %q; got:\n%s", want, out)
		}
	}
}
