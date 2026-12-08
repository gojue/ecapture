// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package monitor

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildNSSKeylog163 builds the 163-byte label/client random/secret record
// emitted by the GoTLS keylog program and by BoringSSL's ssl_log_secret hook:
// label[32] + labellen + client_random[64] + client_random_len + secret[64] +
// secret_len.
func buildNSSKeylog163(t *testing.T) []byte {
	t.Helper()

	label := "CLIENT_RANDOM"
	clientRandom := bytes.Repeat([]byte{0x11}, 32)
	secret := bytes.Repeat([]byte{0x22}, 64)

	var labelBuf [32]byte
	copy(labelBuf[:], label)
	var crBuf, secretBuf [64]byte
	copy(crBuf[:], clientRandom)
	copy(secretBuf[:], secret)

	buf := new(bytes.Buffer)
	write := func(v any) {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			t.Fatalf("binary.Write failed: %v", err)
		}
	}
	write(labelBuf)
	write(uint8(len(label)))
	write(crBuf)
	write(uint8(len(clientRandom)))
	write(secretBuf)
	write(uint8(len(secret)))

	if got := buf.Len(); got != 163 {
		t.Fatalf("built buffer is %d bytes, want 163", got)
	}
	return buf.Bytes()
}

func TestEngineMapDecoder(t *testing.T) {
	valid := buildNSSKeylog163(t)

	tests := []struct {
		engine  string
		mapName string
		valid   []byte
	}{
		// The OpenSSL engine shares the tls module decoder, which recognizes
		// the BoringSSL ssl_log_secret record by its label.
		{engine: string(StackOpenSSL), mapName: "mastersecret_events", valid: valid},
		{engine: string(StackGo), mapName: "mastersecret_go_events", valid: valid},
	}

	for _, tt := range tests {
		t.Run(tt.engine, func(t *testing.T) {
			name, decoder, ok := engineMapDecoder(tt.engine)
			if !ok {
				t.Fatalf("engineMapDecoder(%q) ok = false, want true", tt.engine)
			}
			if name != tt.mapName {
				t.Errorf("engineMapDecoder(%q) map = %q, want %q", tt.engine, name, tt.mapName)
			}
			if decoder == nil {
				t.Fatalf("engineMapDecoder(%q) decoder = nil, want non-nil", tt.engine)
			}

			ev, err := decoder.Decode(nil, tt.valid)
			if err != nil {
				t.Fatalf("Decode(valid) error = %v", err)
			}
			if ev == nil {
				t.Fatal("Decode(valid) returned a nil event")
			}

			got, ok := decoder.GetDecoder(nil)
			if !ok || got == nil {
				t.Fatalf("GetDecoder() = (%v, %v), want non-nil event and true", got, ok)
			}
		})
	}
}

func TestEngineMapDecoderUnknownEngine(t *testing.T) {
	name, decoder, ok := engineMapDecoder("does-not-exist")
	if ok {
		t.Errorf("engineMapDecoder(unknown) ok = true, want false")
	}
	if name != "" {
		t.Errorf("engineMapDecoder(unknown) map = %q, want empty", name)
	}
	if decoder != nil {
		t.Errorf("engineMapDecoder(unknown) decoder = %v, want nil", decoder)
	}
}

func TestDecodersRejectShortBuffer(t *testing.T) {
	short := make([]byte, 8)

	for _, engine := range []string{
		string(StackOpenSSL),
		string(StackGo),
	} {
		t.Run(engine, func(t *testing.T) {
			_, decoder, ok := engineMapDecoder(engine)
			if !ok {
				t.Fatalf("engineMapDecoder(%q) ok = false, want true", engine)
			}
			ev, err := decoder.Decode(nil, short)
			if err == nil {
				t.Fatal("Decode(short) error = nil, want error")
			}
			if ev != nil {
				t.Fatalf("Decode(short) returned non-nil event %v, want nil", ev)
			}
		})
	}
}
