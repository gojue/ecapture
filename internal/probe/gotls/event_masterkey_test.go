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

package gotls

import (
	"strings"
	"testing"
)

// masterSecretSample encodes a kernel mastersecret_gotls_t record (label[32],
// labellen, client_random[64], client_random_len, secret_[64], secret_len)
// followed by pad bytes of trailing perf alignment.
func masterSecretSample(label string, crLen, secretLen uint8, pad int) []byte {
	raw := make([]byte, 0, 163+pad)
	var l [MasterSecretKeyLen]byte
	copy(l[:], label)
	raw = append(raw, l[:]...)
	raw = append(raw, uint8(len(label)))
	cr := make([]byte, EvpMaxMdSize)
	for i := range cr {
		cr[i] = 0xaa
	}
	raw = append(raw, cr...)
	raw = append(raw, crLen)
	secret := make([]byte, EvpMaxMdSize)
	for i := range secret {
		secret[i] = 0xbb
	}
	raw = append(raw, secret...)
	raw = append(raw, secretLen)
	return append(raw, make([]byte, pad)...)
}

func TestMasterSecretDecoderPaddedSample(t *testing.T) {
	ev, err := (&masterSecretEventDecoder{}).Decode(nil, masterSecretSample("CLIENT_RANDOM", 32, 48, 5))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	ms := ev.(*MasterSecretEvent)
	if ms.GetLabel() != "CLIENT_RANDOM" || len(ms.GetClientRandom()) != 32 || len(ms.GetSecret()) != 48 {
		t.Fatalf("decoded label=%q cr=%d secret=%d", ms.GetLabel(), len(ms.GetClientRandom()), len(ms.GetSecret()))
	}
}

func TestMasterSecretDecoderShortSample(t *testing.T) {
	raw := masterSecretSample("CLIENT_RANDOM", 32, 48, 0)
	for _, n := range []int{0, 32, 162} {
		if ev, err := (&masterSecretEventDecoder{}).Decode(nil, raw[:n]); err == nil || ev != nil {
			t.Errorf("Decode(%d bytes) = %v, %v; want nil event and error", n, ev, err)
		}
	}
}

func TestMasterSecretDecoderRejectsOversizedLengths(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
	}{
		{"label", func() []byte {
			r := masterSecretSample("CLIENT_RANDOM", 32, 48, 0)
			r[MasterSecretKeyLen] = 255
			return r
		}()},
		{"client random", masterSecretSample("CLIENT_RANDOM", 255, 48, 0)},
		{"secret", masterSecretSample("CLIENT_RANDOM", 32, 65, 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := (&masterSecretEventDecoder{}).Decode(nil, tt.raw)
			if err == nil || ev != nil {
				t.Fatalf("Decode() = %v, %v; want nil event and error", ev, err)
			}
		})
	}
}

func TestMasterSecretEventAccessorsClampLengths(t *testing.T) {
	ev := &MasterSecretEvent{LabelLen: 255, ClientRandomLen: 255, SecretLen: 255}
	copy(ev.Label[:], "CLIENT_RANDOM")
	_ = ev.String()
	_ = ev.StringHex()
	if !strings.HasPrefix(ev.UUID(), "master_secret_") {
		t.Fatalf("UUID = %q", ev.UUID())
	}
	if got := len(ev.GetLabel()); got != MasterSecretKeyLen {
		t.Errorf("len(GetLabel()) = %d, want %d", got, MasterSecretKeyLen)
	}
	if got := len(ev.GetClientRandom()); got != EvpMaxMdSize {
		t.Errorf("len(GetClientRandom()) = %d, want %d", got, EvpMaxMdSize)
	}
	if got := len(ev.GetSecret()); got != EvpMaxMdSize {
		t.Errorf("len(GetSecret()) = %d, want %d", got, EvpMaxMdSize)
	}
	if err := ev.Validate(); err == nil {
		t.Fatal("Validate accepted oversized lengths")
	}
}
