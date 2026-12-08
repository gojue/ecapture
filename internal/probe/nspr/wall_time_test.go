// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nspr

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/internal/domain"
)

func monoNowNs(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Skipf("clock_gettime unavailable: %v", err)
	}
	return uint64(ts.Sec*1e9 + ts.Nsec)
}

func TestWallTime(t *testing.T) {
	{
		e := &TLSDataEvent{Timestamp: monoNowNs(t)}
		var _ domain.WallClockEvent = e
		d := time.Since(e.WallTime())
		if d < 0 {
			d = -d
		}
		if d > 100*time.Millisecond {
			t.Fatalf("TLSDataEvent WallTime is %v away from now", d)
		}
	}
}
