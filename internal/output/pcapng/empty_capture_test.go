// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pcapng

import (
	"bytes"
	"errors"
	"io"
	"testing"

	lger "github.com/gojue/ecapture/v2/internal/logger"
	"github.com/gojue/ecapture/v2/internal/output/writers"
)

// Close keeps reporting an empty capture so a network subscriber is not told
// it received a complete file; IsEmptyCapture lets local owners downgrade it.
func TestSessionCloseReportsEmptyCapture(t *testing.T) {
	s, err := NewSession(writers.NewIOWriterAdapter(&bytes.Buffer{}, "memory"), 65535, "lo", "", lger.New(io.Discard, false))
	if err != nil {
		t.Fatal(err)
	}
	closeErr := s.Close()
	if closeErr == nil || !IsEmptyCapture(closeErr) {
		t.Fatalf("Close of an empty session = %v, want the empty-capture notice", closeErr)
	}
	if IsEmptyCapture(nil) || IsEmptyCapture(errors.New("write failed")) || IsEmptyCapture(errors.Join(closeErr, errors.New("write failed"))) {
		t.Fatal("IsEmptyCapture accepted an output failure")
	}
	if !IsEmptyCapture(errors.Join(closeErr, closeErr)) {
		t.Fatal("IsEmptyCapture rejected a joined empty-capture notice")
	}
}
