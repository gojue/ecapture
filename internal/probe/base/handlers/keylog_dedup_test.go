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
	"encoding/binary"
	"testing"
)

func dedupTestKey(seq uint64) keylogDedupKey {
	clientRandom := make([]byte, Ssl3RandomSize)
	binary.LittleEndian.PutUint64(clientRandom, seq)
	return newKeylogDedupKey("CLIENT_RANDOM", clientRandom)
}

func TestKeylogDedupKeyDistinguishesLabelAndLength(t *testing.T) {
	clientRandom := []byte{1, 2, 3, 4}
	base := newKeylogDedupKey("CLIENT_RANDOM", clientRandom)
	if base != newKeylogDedupKey("CLIENT_RANDOM", []byte{1, 2, 3, 4}) {
		t.Fatal("equal label and client random must produce equal keys")
	}
	if base == newKeylogDedupKey("EXPORTER_SECRET", clientRandom) {
		t.Fatal("keys with different labels must differ")
	}
	if base == newKeylogDedupKey("CLIENT_RANDOM", []byte{1, 2, 3, 4, 0}) {
		t.Fatal("keys with different client random lengths must differ")
	}
}

func TestKeylogSeenSetStaysBounded(t *testing.T) {
	const limit = 8
	set := newKeylogSeenSet(limit)
	for seq := range uint64(1000) {
		set.add(dedupTestKey(seq))
		if set.size() > limit {
			t.Fatalf("after %d insertions the set holds %d keys, limit %d", seq+1, set.size(), limit)
		}
	}
	// The most recent limit/2 keys are always remembered.
	for seq := uint64(1000 - limit/2); seq < 1000; seq++ {
		if !set.has(dedupTestKey(seq)) {
			t.Fatalf("recent key %d was evicted", seq)
		}
	}
	if set.has(dedupTestKey(0)) {
		t.Fatal("oldest key should have been evicted")
	}
}

func TestKeylogSeenSetAddIsIdempotent(t *testing.T) {
	set := newKeylogSeenSet(4)
	key := dedupTestKey(1)
	for range 10 {
		set.add(key)
	}
	if set.size() != 1 {
		t.Fatalf("repeated add stored %d keys, want 1", set.size())
	}
}

func tls12DedupEvent(seq uint64) *mockMasterSecretEvent {
	clientRandom := make([]byte, Ssl3RandomSize)
	binary.LittleEndian.PutUint64(clientRandom, seq)
	masterKey := make([]byte, MasterSecretMaxLen)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	return &mockMasterSecretEvent{version: 0x0303, clientRandom: clientRandom, masterKey: masterKey}
}

// A long-running capture must not remember every connection it has seen.
func TestKeylogHandlerDedupSetIsBounded(t *testing.T) {
	handler := NewKeylogHandler(newMockKeylogWriter())
	event := tls12DedupEvent(0)
	for seq := range uint64(maxSeenKeys + maxSeenKeys/2) {
		binary.LittleEndian.PutUint64(event.clientRandom, seq)
		if err := handler.Handle(event); err != nil {
			t.Fatal(err)
		}
	}
	if got := handler.seenKeys.size(); got > maxSeenKeys {
		t.Fatalf("dedup set holds %d keys after %d connections, want <= %d",
			got, maxSeenKeys+maxSeenKeys/2, maxSeenKeys)
	}
}

// Recent duplicates are suppressed. Once a key is evicted, the same secret is
// written again, which NSS key log consumers tolerate.
func TestKeylogHandlerEvictedKeyIsWrittenAgain(t *testing.T) {
	writer := &mockKeylogDedupWriter{}
	handler := NewKeylogHandler(writer)
	handler.seenKeys = newKeylogSeenSet(4)

	first := tls12DedupEvent(1)
	for range 2 {
		if err := handler.Handle(first); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(writer.written); got != 1 {
		t.Fatalf("duplicate within the dedup window wrote %d lines, want 1", got)
	}

	for seq := uint64(2); seq < 6; seq++ {
		if err := handler.Handle(tls12DedupEvent(seq)); err != nil {
			t.Fatal(err)
		}
	}
	writer.written = nil
	if err := handler.Handle(first); err != nil {
		t.Fatal(err)
	}
	if got := len(writer.written); got != 1 {
		t.Fatalf("evicted key wrote %d lines, want it written again once", got)
	}
}
