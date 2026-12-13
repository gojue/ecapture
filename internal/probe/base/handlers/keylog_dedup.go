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

// maxSeenKeys bounds the number of (label, client random) pairs the keylog
// handler remembers for deduplication. A long-running capture sees an unbounded
// number of connections, so the set must not grow with them.
//
// Duplicate master-secret events for one connection arrive while its handshake
// is in progress, so only recent keys are needed. When a key is forgotten and
// the same secret is reported again, the handler writes the same keylog line a
// second time. NSS key log consumers such as Wireshark accept repeated lines.
const maxSeenKeys = 1 << 16

// keylogDedupKey identifies one written keylog line by label and client
// random. It is a fixed-size value, so every remembered key costs the same
// amount of memory regardless of how it was produced.
type keylogDedupKey struct {
	label        string
	clientRandom [EvpMaxMdSize]byte
	length       uint8
}

func newKeylogDedupKey(label string, clientRandom []byte) keylogDedupKey {
	key := keylogDedupKey{label: label}
	key.length = uint8(copy(key.clientRandom[:], clientRandom))
	return key
}

// keylogSeenSet is a bounded dedup set made of two generations. New keys go
// into the current generation. When it holds limit/2 keys it becomes the
// previous generation and the old previous generation is dropped, so the set
// never holds more than limit keys and every key is remembered for at least
// limit/2 later insertions.
type keylogSeenSet struct {
	current        map[keylogDedupKey]struct{}
	previous       map[keylogDedupKey]struct{}
	generationSize int
}

func newKeylogSeenSet(limit int) *keylogSeenSet {
	return &keylogSeenSet{
		current:        make(map[keylogDedupKey]struct{}),
		generationSize: max(limit/2, 1),
	}
}

func (s *keylogSeenSet) has(key keylogDedupKey) bool {
	if _, ok := s.current[key]; ok {
		return true
	}
	_, ok := s.previous[key]
	return ok
}

func (s *keylogSeenSet) add(key keylogDedupKey) {
	if s.has(key) {
		return
	}
	if len(s.current) >= s.generationSize {
		s.previous = s.current
		s.current = make(map[keylogDedupKey]struct{})
	}
	s.current[key] = struct{}{}
}

func (s *keylogSeenSet) size() int {
	return len(s.current) + len(s.previous)
}

func (s *keylogSeenSet) reset() {
	s.current = make(map[keylogDedupKey]struct{})
	s.previous = nil
}
