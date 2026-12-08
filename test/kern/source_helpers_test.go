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

package kern

import "strings"

// extractFunction returns the body of the first function whose definition
// starts with prefix, up to the closing brace at column zero.
func extractFunction(source, prefix string) string {
	start := strings.Index(source, prefix)
	if start < 0 {
		return ""
	}
	end := strings.Index(source[start:], "\n}\n")
	if end < 0 {
		return ""
	}
	return source[start : start+end+3]
}
