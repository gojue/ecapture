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
	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/probe/gotls"
	"github.com/gojue/ecapture/v2/internal/probe/openssl"
)

// engineMapDecoder maps an engine name to its keylog map and decoder. The
// decoders are the ones the standalone modules use, so a secret is decoded
// and validated identically whichever command captured it.
func engineMapDecoder(engine string) (string, domain.EventDecoder, bool) {
	switch engine {
	case string(StackOpenSSL):
		return "mastersecret_events", openssl.NewKeylogDecoder(), true
	case string(StackGo):
		return "mastersecret_go_events", gotls.NewKeylogDecoder(), true
	}
	return "", nil, false
}
