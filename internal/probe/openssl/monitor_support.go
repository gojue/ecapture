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

package openssl

import (
	"fmt"

	"github.com/gojue/ecapture/v2/internal/domain"
)

// KeylogLibrary describes how to attach the OpenSSL/BoringSSL keylog uprobes
// to a libssl.so discovered at runtime by the monitor probe.
type KeylogLibrary struct {
	Version     string
	Asset       string
	IsBoringSSL bool
	// Hooks are the exported functions the keylog program attaches to, as in
	// the tls module's keylog mode (MasterHookFuncs).
	Hooks []string
	// BoringSSLKeylogAddr is the file offset of BoringSSL's ssl_log_secret, or
	// zero when it could not be resolved (Hooks are then used instead).
	BoringSSLKeylogAddr uint64
}

// DetectKeylogLibrary resolves the keylog asset and hooks for the given
// libssl.so path. It reuses the tls module's version detection and asset
// selection, so the monitor attaches the same bytecode the tls command would.
func DetectKeylogLibrary(soPath string) (*KeylogLibrary, error) {
	c := NewConfig()
	c.OpensslPath = soPath
	if err := c.getSslBpfFile(soPath, ""); err != nil {
		return nil, err
	}
	lib := &KeylogLibrary{
		Version:     c.SslVersion,
		Asset:       c.SslBpfFile,
		IsBoringSSL: c.IsBoringSSL,
		Hooks:       c.MasterHookFuncs,
	}
	if c.IsBoringSSL {
		if addr, err := findBoringSSLKeylogAddress(soPath); err == nil {
			lib.BoringSSLKeylogAddr = addr
		}
	}
	if lib.Asset == "" {
		return nil, fmt.Errorf("could not resolve OpenSSL keylog asset for %s", soPath)
	}
	if len(lib.Hooks) == 0 {
		lib.Hooks = masterKeyHookFuncs
	}
	return lib, nil
}

// NewKeylogDecoder returns the decoder the tls module uses for the
// mastersecret_events map (OpenSSL master secrets and BoringSSL keylog
// records), so the monitor decodes them identically.
func NewKeylogDecoder() domain.EventDecoder {
	return &masterSecretEventDecoder{}
}
