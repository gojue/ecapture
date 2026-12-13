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

package bash

import (
	"slices"
	"testing"
)

// RHEL, Fedora and SUSE install libreadline under /lib64 or /usr/lib64; those
// directories must be searched, before the generic lib directories.
func TestLibraryCandidatePathsIncludeLib64(t *testing.T) {
	const lib = "libreadline.so.8"
	paths := libraryCandidatePaths(lib)

	idx := func(p string) int { return slices.Index(paths, p) }
	for _, want := range []string{"/lib64/" + lib, "/usr/lib64/" + lib} {
		if idx(want) < 0 {
			t.Fatalf("candidate paths missing %q: %v", want, paths)
		}
	}
	if idx("/usr/lib64/"+lib) > idx("/usr/lib/"+lib) || idx("/lib64/"+lib) > idx("/lib/"+lib) {
		t.Fatalf("lib64 candidates must precede generic lib candidates: %v", paths)
	}
}
