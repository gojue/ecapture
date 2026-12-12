// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package clock

import (
	"math"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMonoToWallIsCloseToNow(t *testing.T) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Skipf("clock_gettime unavailable: %v", err)
	}
	mono := uint64(ts.Sec*1e9 + ts.Nsec)
	d := time.Since(MonoToWall(mono))
	if d < 0 {
		d = -d
	}
	if d > 50*time.Millisecond {
		t.Fatalf("MonoToWall differs from now by %v", d)
	}
}

func TestMonoToWallFallsBackOnInvalidSample(t *testing.T) {
	for _, sample := range []uint64{0, math.MaxInt64, math.MaxUint64} {
		before := time.Now()
		got := MonoToWall(sample)
		if got.Before(before) || got.After(time.Now()) {
			t.Errorf("MonoToWall(%d) = %v, expected current time", sample, got)
		}
	}
}
