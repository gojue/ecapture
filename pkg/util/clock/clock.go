// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package clock converts bpf_ktime_get_ns() timestamps (CLOCK_MONOTONIC) into
// wall-clock time. It has no dependencies on other eCapture packages.
package clock

import (
	"fmt"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// refreshInterval is the maximum age of the cached REALTIME-MONOTONIC offset.
const refreshInterval = int64(time.Second)

var (
	cachedOffset atomic.Int64 // CLOCK_REALTIME - CLOCK_MONOTONIC, ns
	cachedAt     atomic.Int64 // CLOCK_MONOTONIC (ns) when cachedOffset was computed; 0 = never
)

// sample reads both clocks and returns the current monotonic time and offset.
func sample() (mono int64, offset int64, err error) {
	var tsReal, tsMono unix.Timespec
	if err = unix.ClockGettime(unix.CLOCK_REALTIME, &tsReal); err != nil {
		return 0, 0, fmt.Errorf("failed to get CLOCK_REALTIME: %w", err)
	}
	if err = unix.ClockGettime(unix.CLOCK_MONOTONIC, &tsMono); err != nil {
		return 0, 0, fmt.Errorf("failed to get CLOCK_MONOTONIC: %w", err)
	}
	realNs := tsReal.Sec*1e9 + tsReal.Nsec
	mono = tsMono.Sec*1e9 + tsMono.Nsec
	return mono, realNs - mono, nil
}

// offset returns the cached offset, refreshing it when older than
// refreshInterval. On failure it returns the last known offset and the error.
func offset() (int64, error) {
	var tsMono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &tsMono); err == nil {
		now := tsMono.Sec*1e9 + tsMono.Nsec
		if at := cachedAt.Load(); at != 0 && now-at >= 0 && now-at < refreshInterval {
			return cachedOffset.Load(), nil
		}
	}
	mono, off, err := sample()
	if err != nil {
		return cachedOffset.Load(), err
	}
	cachedOffset.Store(off)
	cachedAt.Store(mono)
	return off, nil
}

// Offset returns CLOCK_REALTIME - CLOCK_MONOTONIC in nanoseconds, refreshed at
// most once per second. It is safe for concurrent use. If the clocks cannot be
// read it returns the last known value (0 if none).
func Offset() int64 {
	off, _ := offset()
	return off
}

// MonoToWall converts a bpf_ktime_get_ns() timestamp into wall-clock time.
// If clock_gettime fails it returns time.Now().
func MonoToWall(monoNs uint64) time.Time {
	off, err := offset()
	if err != nil {
		return time.Now()
	}
	return time.Unix(0, int64(monoNs)+off)
}
