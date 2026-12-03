// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package tcp

import (
	"testing"

	"github.com/gojue/ecapture/v2/internal/factory"
)

func TestTCPRegisteredInFactory(t *testing.T) {
	if factory.ProbeTypeTCP != "tcp" {
		t.Fatalf("ProbeTypeTCP = %q, want \"tcp\"", factory.ProbeTypeTCP)
	}
	p, err := factory.CreateProbe(factory.ProbeTypeTCP)
	if err != nil {
		t.Fatalf("CreateProbe(tcp): %v", err)
	}
	if p == nil {
		t.Fatal("CreateProbe(tcp) returned a nil probe")
	}
	if _, ok := p.(*Probe); !ok {
		t.Fatalf("CreateProbe(tcp) = %T, want *tcp.Probe", p)
	}
	if p.Name() != "tcp" {
		t.Errorf("Name() = %q, want \"tcp\"", p.Name())
	}
}
