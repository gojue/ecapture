// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package clock converts bpf_ktime_get_ns() timestamps (CLOCK_MONOTONIC) into
// wall-clock time. It has no dependencies on other eCapture packages.
package clock

import (
	"math"
	"time"

	"golang.org/x/sys/unix"
)

// MonoToWall converts a bpf_ktime_get_ns() sample to Unix time. Use the
// current time for missing or unrepresentable samples and clock failures.
func MonoToWall(monoNs uint64) time.Time {
	var mono unix.Timespec
	if monoNs == 0 || monoNs > math.MaxInt64 || unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono) != nil {
		return time.Now()
	}
	now := time.Now()
	offset := now.UnixNano() - mono.Nano()
	if offset > 0 && int64(monoNs) > math.MaxInt64-offset {
		return now
	}
	return time.Unix(0, int64(monoNs)+offset)
}
