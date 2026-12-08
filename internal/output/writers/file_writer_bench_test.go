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

package writers

import (
	"path/filepath"
	"strings"
	"testing"
)

// BenchmarkFileWriterKeylogRecord writes and flushes one NSS keylog line per
// operation to a regular file, as the keylog handler does for each TLS 1.2
// connection. The result depends on the storage under TMPDIR: on tmpfs an
// fsync is almost free, so run it on the disk of interest.
func BenchmarkFileWriterKeylogRecord(b *testing.B) {
	path := filepath.Join(b.TempDir(), "keylog.log")
	w, err := NewFileWriter(FileWriterConfig{Path: path, Truncate: true, Permissions: 0600})
	if err != nil {
		b.Fatal(err)
	}
	record := []byte("CLIENT_RANDOM " + strings.Repeat("ab", 32) + " " + strings.Repeat("cd", 48) + "\n")
	b.ReportAllocs()
	b.SetBytes(int64(len(record)))
	b.ResetTimer()
	for range b.N {
		if _, err := w.Write(record); err != nil {
			b.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	if err := w.Close(); err != nil {
		b.Fatal(err)
	}
}
