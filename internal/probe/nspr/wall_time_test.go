// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package nspr

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestGetTimestampUsesCaptureTime(t *testing.T) {
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		t.Fatal(err)
	}
	const delay = 5 * time.Second
	if mono.Nano() <= int64(delay) {
		t.Skip("shorter uptime than the simulated dispatch delay")
	}
	event := &TLSDataEvent{Timestamp: uint64(mono.Nano() - int64(delay))}
	if age := time.Since(event.GetTimestamp()); (age - delay).Abs() > time.Second {
		t.Fatalf("capture age = %v, want near %v", age, delay)
	}
}
