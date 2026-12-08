// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package clock

import (
	"sync"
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

func TestOffsetConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				_ = Offset()
				_ = MonoToWall(uint64(j))
			}
		}()
	}
	wg.Wait()
	if Offset() <= 0 {
		t.Fatalf("expected positive offset, got %d", Offset())
	}
}
