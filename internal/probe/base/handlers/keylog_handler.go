// Copyright 2022 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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
	"crypto"
	_ "crypto/sha256" // Register SHA-256 for HKDF.
	_ "crypto/sha512" // Register SHA-384 and SHA-512 for HKDF.
	stderrors "errors"
	"fmt"
	"sync"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/output/writers"
	"github.com/gojue/ecapture/v2/pkg/util/hkdf"
)

const (
	// SSL/TLS key sizes
	Ssl3RandomSize     = 32
	MasterSecretMaxLen = 48
	EvpMaxMdSize       = 64
)

// MasterSecretEvent defines the interface for master secret key events.
// This follows the NSS Key Log Format used by Wireshark and other tools.
type MasterSecretEvent interface {
	domain.Event
	GetVersion() int32
	GetClientRandom() []byte
	GetMasterKey() []byte
	// TLS 1.3 specific methods
	GetCipherId() uint32
	GetEarlySecret() []byte
	GetHandshakeSecret() []byte
	GetHandshakeTrafficHash() []byte
	GetClientAppTrafficSecret() []byte
	GetServerAppTrafficSecret() []byte
	GetExporterMasterSecret() []byte
}

// GoTLSMasterSecretEvent defines the interface for GoTLS-style master secret events.
// GoTLS uses a label-based format (e.g., "CLIENT_HANDSHAKE_TRAFFIC_SECRET").
type GoTLSMasterSecretEvent interface {
	domain.Event
	GetLabel() string
	GetClientRandom() []byte
	GetSecret() []byte
}

// DirectTrafficSecretEvent is implemented by TLS libraries, such as GnuTLS,
// that expose the final TLS 1.3 traffic secrets directly. This differs from
// OpenSSL events, where the handler may need to derive handshake traffic
// secrets from an internal handshake secret and transcript hash.
type DirectTrafficSecretEvent interface {
	domain.Event
	IsTLS13() bool
	GetClientRandom() []byte
	GetMasterKey() []byte
	GetTLS13SecretLength() int
	GetClientEarlyTrafficSecret() []byte
	GetClientHandshakeTrafficSecret() []byte
	GetServerHandshakeTrafficSecret() []byte
	GetClientAppTrafficSecret() []byte
	GetServerAppTrafficSecret() []byte
	GetExporterMasterSecret() []byte
}

// KeylogHandler handles TLS master secret events by writing them in NSS Key Log Format.
// The output format is compatible with Wireshark for TLS decryption.
//
// NSS Key Log Format:
//
//	CLIENT_RANDOM <64 hex digits client random> <96 hex digits master secret>
//	CLIENT_HANDSHAKE_TRAFFIC_SECRET <64 hex digits> <64+ hex digits>
//	SERVER_HANDSHAKE_TRAFFIC_SECRET <64 hex digits> <64+ hex digits>
//	CLIENT_TRAFFIC_SECRET_0 <64 hex digits> <64+ hex digits>
//	SERVER_TRAFFIC_SECRET_0 <64 hex digits> <64+ hex digits>
//	EXPORTER_SECRET <64 hex digits> <64+ hex digits>
type KeylogHandler struct {
	writer   writers.OutputWriter
	mu       sync.Mutex
	seenKeys *keylogSeenSet // Deduplicate keys (bounded)
	closed   bool
	closeErr error
}

func (h *KeylogHandler) Writer() writers.OutputWriter {
	return h.writer
}

func (h *KeylogHandler) Supports(event domain.Event) bool {
	return isSecretEvent(event)
}

func isSecretEvent(event domain.Event) bool {
	if event == nil {
		return false
	}
	if _, ok := event.(GoTLSMasterSecretEvent); ok {
		return true
	}
	if _, ok := event.(DirectTrafficSecretEvent); ok {
		return true
	}
	_, ok := event.(MasterSecretEvent)
	return ok
}

// NewKeylogHandler creates a new KeylogHandler with the provided writer.
func NewKeylogHandler(writer writers.OutputWriter) *KeylogHandler {
	if writer == nil {
		writer = writers.NewStdoutWriter()
	}
	return &KeylogHandler{
		writer:   writer,
		seenKeys: newKeylogSeenSet(maxSeenKeys),
	}
}

// Handle processes a master secret event and writes it in NSS Key Log Format.
func (h *KeylogHandler) Handle(event domain.Event) error {
	if event == nil {
		return errors.New(errors.ErrCodeEventValidation, "event cannot be nil")
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New(errors.ErrCodeEventDispatch, "keylog handler is closed")
	}
	if !h.Supports(event) {
		return errors.New(errors.ErrCodeEventDispatch, "keylog handler does not support event")
	}

	// Try GoTLS-style event first (label-based format)
	if goEvent, ok := event.(GoTLSMasterSecretEvent); ok {
		return h.handleGoTLS(goEvent)
	}

	if directEvent, ok := event.(DirectTrafficSecretEvent); ok {
		return h.handleDirectTrafficSecrets(directEvent)
	}

	// Try OpenSSL-style event (version-based format)
	msEvent, ok := event.(MasterSecretEvent)
	if ok {
		version := msEvent.GetVersion()

		// TLS 1.2 and earlier use CLIENT_RANDOM format
		if version <= 0x0303 || version == 0xfefd { // TLS <= 1.2 or DTLS 1.2
			return h.handleTLS12(msEvent)
		}

		// TLS 1.3 uses multiple secret types
		return h.handleTLS13(msEvent)
	}

	// event is not a master secret event
	return errors.New(errors.ErrCodeEventValidation, "event is not a master secret event")
}

func (h *KeylogHandler) handleDirectTrafficSecrets(event DirectTrafficSecretEvent) error {
	clientRandom := event.GetClientRandom()
	if len(clientRandom) < Ssl3RandomSize {
		return errors.New(errors.ErrCodeEventValidation,
			fmt.Sprintf("client random too short: %d bytes", len(clientRandom)))
	}

	clientRandom = clientRandom[:Ssl3RandomSize]
	if !event.IsTLS13() {
		masterKey := event.GetMasterKey()
		if len(masterKey) < MasterSecretMaxLen {
			return errors.New(errors.ErrCodeEventValidation,
				fmt.Sprintf("master key too short: %d bytes", len(masterKey)))
		}
		masterKey = masterKey[:MasterSecretMaxLen]
		if isZeroBytes(masterKey) {
			return nil
		}

		dedupKey := newKeylogDedupKey(hkdf.KeyLogLabelTLS12, clientRandom)
		if h.seenKeys.has(dedupKey) {
			return nil
		}
		line := fmt.Sprintf("%s %x %x", hkdf.KeyLogLabelTLS12, clientRandom, masterKey)
		if _, err := h.writer.Write([]byte(line)); err != nil {
			return errors.Wrap(errors.ErrCodeEventDispatch, "failed to write keylog entry", err)
		}
		if err := h.writer.Flush(); err != nil {
			return errors.Wrap(errors.ErrCodeEventDispatch, "failed to flush keylog entry", err)
		}
		h.seenKeys.add(dedupKey)
		return nil
	}

	secretLength := event.GetTLS13SecretLength()
	if secretLength != 32 && secretLength != 48 {
		return errors.New(errors.ErrCodeEventValidation,
			fmt.Sprintf("invalid TLS 1.3 secret length: %d", secretLength))
	}

	secrets := []struct {
		label string
		data  []byte
	}{
		{hkdf.KeyLogLabelClientEarlyTafficSecret, event.GetClientEarlyTrafficSecret()},
		{hkdf.KeyLogLabelClientHandshake, event.GetClientHandshakeTrafficSecret()},
		{hkdf.KeyLogLabelServerHandshake, event.GetServerHandshakeTrafficSecret()},
		{hkdf.KeyLogLabelClientTraffic, event.GetClientAppTrafficSecret()},
		{hkdf.KeyLogLabelServerTraffic, event.GetServerAppTrafficSecret()},
		{hkdf.KeyLogLabelExporterSecret, event.GetExporterMasterSecret()},
	}
	for _, secret := range secrets {
		if len(secret.data) < secretLength {
			return errors.New(errors.ErrCodeEventValidation,
				fmt.Sprintf("%s too short: %d bytes", secret.label, len(secret.data)))
		}
		data := secret.data[:secretLength]
		if isZeroBytes(data) {
			continue
		}

		dedupKey := newKeylogDedupKey(secret.label, clientRandom)
		if h.seenKeys.has(dedupKey) {
			continue
		}
		line := fmt.Sprintf("%s %x %x", secret.label, clientRandom, data)
		if _, err := h.writer.Write([]byte(line)); err != nil {
			return errors.Wrap(errors.ErrCodeEventDispatch,
				fmt.Sprintf("failed to write %s", secret.label), err)
		}
		h.seenKeys.add(dedupKey)
	}
	return nil
}

// handleTLS12 writes TLS 1.2 (and earlier) master secrets.
func (h *KeylogHandler) handleTLS12(event MasterSecretEvent) error {
	clientRandom := event.GetClientRandom()
	masterKey := event.GetMasterKey()

	if len(clientRandom) < Ssl3RandomSize {
		return errors.New(errors.ErrCodeEventValidation,
			fmt.Sprintf("client random too short: %d bytes", len(clientRandom)))
	}
	if len(masterKey) < MasterSecretMaxLen {
		return errors.New(errors.ErrCodeEventValidation,
			fmt.Sprintf("master key too short: %d bytes", len(masterKey)))
	}

	// Skip if master key is all zeros (eBPF captured before handshake completion)
	if isZeroBytes(masterKey[:MasterSecretMaxLen]) {
		return nil // Silently skip - not an error, just captured too early
	}

	// Format: CLIENT_RANDOM <client_random> <master_secret>
	line := fmt.Sprintf("%s %x %x",
		hkdf.KeyLogLabelTLS12,
		clientRandom[:Ssl3RandomSize],
		masterKey[:MasterSecretMaxLen])

	// Use client_random as dedup key to avoid multiple captures of same connection
	// This ensures we only write the first valid (non-zero) master secret
	dedupKey := newKeylogDedupKey(hkdf.KeyLogLabelTLS12, clientRandom[:Ssl3RandomSize])
	if h.seenKeys.has(dedupKey) {
		return nil // Skip duplicate - already captured this connection
	}

	// Write to output
	if _, err := h.writer.Write([]byte(line)); err != nil {
		return errors.Wrap(errors.ErrCodeEventDispatch, "failed to write keylog entry", err)
	}
	err := h.writer.Flush()
	if err != nil {
		return errors.Wrap(errors.ErrCodeEventDispatch, "failed to flush keylog entry", err)
	}
	// Mark this client_random as seen
	h.seenKeys.add(dedupKey)
	return nil
}

// handleGoTLS writes GoTLS-style master secrets using label-based format.
// Format: LABEL CLIENT_RANDOM SECRET
func (h *KeylogHandler) handleGoTLS(event GoTLSMasterSecretEvent) error {
	label := event.GetLabel()
	clientRandom := event.GetClientRandom()
	secret := event.GetSecret()

	if label == "" {
		return errors.New(errors.ErrCodeEventValidation, "label is empty")
	}
	if len(clientRandom) == 0 {
		return errors.New(errors.ErrCodeEventValidation, "client random is empty")
	}
	if len(secret) == 0 {
		return errors.New(errors.ErrCodeEventValidation, "secret is empty")
	}

	// Skip if secret is all zeros (eBPF captured before handshake completion)
	if isZeroBytes(secret) {
		return nil // Silently skip - not an error, just captured too early
	}

	// Format: LABEL <client_random_hex> <secret_hex>
	// This is the standard NSS Key Log Format used by Wireshark
	line := fmt.Sprintf("%s %x %x", label, clientRandom, secret)

	// Use label+client_random as dedup key to avoid multiple captures
	dedupKey := newKeylogDedupKey(label, clientRandom)
	if h.seenKeys.has(dedupKey) {
		return nil // Skip duplicate - already captured
	}

	// Write to output
	if _, err := h.writer.Write([]byte(line)); err != nil {
		return errors.Wrap(errors.ErrCodeEventDispatch, "failed to write keylog entry", err)
	}

	// Mark as seen
	h.seenKeys.add(dedupKey)
	return nil
}

// handleTLS13 writes TLS 1.3 secrets.
func (h *KeylogHandler) handleTLS13(event MasterSecretEvent) error {
	clientRandom := event.GetClientRandom()
	if len(clientRandom) < Ssl3RandomSize {
		return errors.New(errors.ErrCodeEventValidation,
			fmt.Sprintf("client random too short: %d bytes", len(clientRandom)))
	}

	clientRandom = clientRandom[:Ssl3RandomSize]

	var length int
	var transcript crypto.Hash
	// hashLenEvent marks BoringSSL master-secret events (hash_len in the CipherId slot).
	hashLenEvent := false
	switch uint16(event.GetCipherId() & 0x0000FFFF) {
	case hkdf.TlsAes128GcmSha256, hkdf.TlsChacha20Poly1305Sha256,
		hkdf.TlsAes128CcmSha256, hkdf.TlsAes128Ccm8Sha256,
		hkdf.TlsAegis128lSha256:
		length = 32
		transcript = crypto.SHA256
	case hkdf.TlsAes256GcmSha384:
		length = 48
		transcript = crypto.SHA384
	case hkdf.TlsAegis256Sha512:
		length = 64
		transcript = crypto.SHA512
	default:
		// BoringSSL master-secret events carry the TLS 1.3 hash length in this slot
		// (mastersecret_bssl_t.hash_len, decoded into CipherId), not a cipher id. Real
		// TLS 1.3 cipher ids are >= 0x1301. Only the supported hash lengths are valid
		// here; unknown suites are not guessed below.
		if n := int(event.GetCipherId()); n == 32 || n == 48 {
			length = n
			hashLenEvent = true
		}
		// transcript stays 0: the handshake-secret HKDF branch below stays skipped.
	}

	// Write each TLS 1.3 secret type if available
	secrets := map[string][]byte{
		hkdf.KeyLogLabelClientTraffic:  event.GetClientAppTrafficSecret(),
		hkdf.KeyLogLabelServerTraffic:  event.GetServerAppTrafficSecret(),
		hkdf.KeyLogLabelExporterSecret: event.GetExporterMasterSecret(),
	}
	// CLIENT_EARLY_TRAFFIC_SECRET is only emitted for BoringSSL, whose slot carries
	// SSL_HANDSHAKE::early_traffic_secret_, the real 0-RTT client traffic secret (zero,
	// and therefore skipped, without early data). OpenSSL events (real cipher ids) carry
	// ssl->early_secret there: the HKDF-Extract Early Secret, a per-hash constant without
	// a PSK and never a traffic secret. Their eBPF probes send zero, and the slot is
	// ignored here as well so stale or foreign producers cannot emit a bogus line.
	if hashLenEvent {
		secrets[hkdf.KeyLogLabelClientEarlyTafficSecret] = event.GetEarlySecret()
	}
	if len(event.GetHandshakeSecret()) != 0 && !isZeroBytes(event.GetHandshakeSecret()) &&
		len(event.GetHandshakeTrafficHash()) != 0 && !isZeroBytes(event.GetHandshakeTrafficHash()) &&
		transcript != 0 {
		secrets[hkdf.KeyLogLabelClientHandshake] = hkdf.ExpandLabel(event.GetHandshakeSecret()[:length], hkdf.ClientHandshakeTrafficLabel, event.GetHandshakeTrafficHash()[:length], length, transcript)
		secrets[hkdf.KeyLogLabelServerHandshake] = hkdf.ExpandLabel(event.GetHandshakeSecret()[:length], hkdf.ServerHandshakeTrafficLabel, event.GetHandshakeTrafficHash()[:length], length, transcript)
	}

	if length == 0 {
		// The cipher id is unknown or unavailable (e.g. 0). Do not guess a
		// length from the zero-padded buffers: a real secret may legitimately
		// end in 0x00, and a 64-byte SHA-512 suite would be mistaken for
		// corruption. Skip the event instead of emitting a truncated key.
		return nil
	}

	for label, data := range secrets {
		if len(data) == 0 || isZeroBytes(data) {
			continue // Skip empty or zero secrets
		}

		if length > len(data) {
			continue
		}
		data = data[:length]

		// Use label+client_random as dedup key
		dedupKey := newKeylogDedupKey(label, clientRandom)
		if h.seenKeys.has(dedupKey) {
			continue // Already written this secret type for this connection
		}

		line := fmt.Sprintf("%s %x %x", label, clientRandom, data)

		// Write to output
		if _, err := h.writer.Write([]byte(line)); err != nil {
			return errors.Wrap(errors.ErrCodeEventDispatch,
				fmt.Sprintf("failed to write %s", label), err)
		}

		h.seenKeys.add(dedupKey)
	}

	return nil
}

// Close closes the handler and releases resources.
func (h *KeylogHandler) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return h.closeErr
	}
	h.closed = true

	// Clear the seen keys map
	h.seenKeys.reset()

	if h.writer == nil {
		return nil
	}
	h.closeErr = stderrors.Join(h.writer.Flush(), h.writer.Close())
	return h.closeErr
}

// isZeroBytes checks if a byte slice contains only zeros.
func isZeroBytes(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

// Name returns the handler's identifier.
func (h *KeylogHandler) Name() string {
	return ModeKeylog
}
