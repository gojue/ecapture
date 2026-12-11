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

package handlers

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/gojue/ecapture/v2/pkg/util/hkdf"
)

// tls13NoPSKEarlySecretSHA256 returns HKDF-Extract(0, 0) for SHA-256, i.e.
// HMAC-SHA256(key=32 zero bytes, msg=32 zero bytes): the TLS 1.3 Early Secret of
// every handshake without a PSK. It is what OpenSSL keeps in ssl->early_secret.
func tls13NoPSKEarlySecretSHA256(t *testing.T) []byte {
	t.Helper()
	zeros := make([]byte, sha256.Size)
	mac := hmac.New(sha256.New, zeros)
	mac.Write(zeros)
	sum := mac.Sum(nil)
	const want = "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
	if got := hex.EncodeToString(sum); got != want {
		t.Fatalf("HKDF-Extract(0,0) SHA-256 = %s, want %s", got, want)
	}
	out := make([]byte, EvpMaxMdSize)
	copy(out, sum)
	return out
}

// TestKeylogHandlerTLS13SkipsZeroEarlySecret verifies that a zero early slot never
// produces a CLIENT_EARLY_TRAFFIC_SECRET line, while a non-zero BoringSSL
// early_traffic_secret_ (hash_len in the CipherId slot) is still emitted.
func TestKeylogHandlerTLS13SkipsZeroEarlySecret(t *testing.T) {
	clientRandom := bytes.Repeat([]byte{0x5a}, Ssl3RandomSize)
	app := bytes.Repeat([]byte{0x33}, EvpMaxMdSize)

	for _, cipher := range []uint32{uint32(hkdf.TlsAes128GcmSha256), 32} {
		writer := newMockKeylogWriter()
		handler := NewKeylogHandler(writer)
		event := &mockMasterSecretEvent{
			version:                0x0304,
			clientRandom:           clientRandom,
			cipherId:               cipher,
			earlySecret:            make([]byte, EvpMaxMdSize),
			clientAppTrafficSecret: app,
		}
		if err := handler.Handle(event); err != nil {
			t.Fatalf("cipher %#x: Handle: %v", cipher, err)
		}
		out := writer.String()
		if strings.Contains(out, hkdf.KeyLogLabelClientEarlyTafficSecret) {
			t.Errorf("cipher %#x: zero early secret must not be emitted, got %q", cipher, out)
		}
		if !strings.Contains(out, hkdf.KeyLogLabelClientTraffic) {
			t.Errorf("cipher %#x: expected %s line, got %q", cipher, hkdf.KeyLogLabelClientTraffic, out)
		}
	}

	// BoringSSL with 0-RTT: early_traffic_secret_ is a real traffic secret.
	writer := newMockKeylogWriter()
	handler := NewKeylogHandler(writer)
	early := bytes.Repeat([]byte{0x44}, EvpMaxMdSize)
	event := &mockMasterSecretEvent{
		version:      0x0304,
		clientRandom: clientRandom,
		cipherId:     32, // BoringSSL hash_len
		earlySecret:  early,
	}
	if err := handler.Handle(event); err != nil {
		t.Fatalf("BoringSSL: Handle: %v", err)
	}
	want := fmt.Sprintf("%s %x %x", hkdf.KeyLogLabelClientEarlyTafficSecret, clientRandom, early[:32])
	if got := strings.TrimRight(writer.String(), "\n"); got != want {
		t.Errorf("BoringSSL early traffic secret: got %q, want %q", got, want)
	}
}

// TestKeylogHandlerTLS13EmitsNoEarlyTrafficSecretForOpenSSL is the regression test
// for labelling OpenSSL's ssl->early_secret (HKDF-Extract Early Secret, constant per
// hash without a PSK) as CLIENT_EARLY_TRAFFIC_SECRET.
func TestKeylogHandlerTLS13EmitsNoEarlyTrafficSecretForOpenSSL(t *testing.T) {
	writer := newMockKeylogWriter()
	handler := NewKeylogHandler(writer)

	clientRandom := bytes.Repeat([]byte{0xa5}, Ssl3RandomSize)
	app := bytes.Repeat([]byte{0x33}, EvpMaxMdSize)
	event := &mockMasterSecretEvent{
		version:                0x0304,
		clientRandom:           clientRandom,
		cipherId:               0x03001301, // TLS_AES_128_GCM_SHA256 as reported by OpenSSL
		earlySecret:            tls13NoPSKEarlySecretSHA256(t),
		clientAppTrafficSecret: app,
		serverAppTrafficSecret: app,
	}
	if err := handler.Handle(event); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	out := writer.String()
	if strings.Contains(out, hkdf.KeyLogLabelClientEarlyTafficSecret) {
		t.Errorf("OpenSSL event must not emit %s, got %q", hkdf.KeyLogLabelClientEarlyTafficSecret, out)
	}
	for _, label := range []string{hkdf.KeyLogLabelClientTraffic, hkdf.KeyLogLabelServerTraffic} {
		if !strings.Contains(out, label) {
			t.Errorf("expected %s line, got %q", label, out)
		}
	}
}
