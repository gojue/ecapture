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

package gotls

import (
	"debug/buildinfo"
	"debug/elf"
	"fmt"
	"os"
	"runtime"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/pkg/proc"
)

// DetectKeylogAddr resolves the file offset of crypto/tls.(*Config).writeKeyLog
// in the Go binary at binaryPath, so the monitor can attach the keylog uprobe
// without building the full GoTLS config (which also resolves read offsets).
// It also reports whether the binary uses the register ABI so the caller can
// pick the right keylog program.
func DetectKeylogAddr(binaryPath string) (uint64, bool, error) {
	if _, err := os.Stat(binaryPath); err != nil {
		return 0, false, err
	}
	c := NewConfig()
	c.ElfPath = binaryPath

	bi, err := buildinfo.ReadFile(binaryPath)
	if err != nil {
		return 0, false, err
	}
	c.BuildInfo = bi

	ver, err := proc.ExtraceGoVersion(binaryPath)
	if err != nil {
		return 0, false, err
	}
	goElf, err := elf.Open(binaryPath)
	if err != nil {
		return 0, false, err
	}
	defer func() {
		_ = goElf.Close()
		c.goElf = nil
	}()

	switch goElf.FileHeader.Machine.String() {
	case elf.EM_AARCH64.String():
		c.goElfArch = "arm64"
	case elf.EM_X86_64.String():
		c.goElfArch = "amd64"
	case elf.EM_LOONGARCH.String():
		c.goElfArch = "loong64"
	default:
		return 0, false, fmt.Errorf("unsupported Go binary architecture: %s", goElf.FileHeader.Machine)
	}
	if c.goElfArch != runtime.GOARCH {
		return 0, false, fmt.Errorf("go binary arch %s does not match host %s", c.goElfArch, runtime.GOARCH)
	}
	c.goElf = goElf
	// Same rule as parserGoElf: the register ABI is used since Go 1.17.
	c.IsRegisterABI = ver.After(1, 17)

	for _, s := range bi.Settings {
		if s.Key == "-buildmode" && s.Value == "pie" {
			c.IsPieBuildMode = true
		}
	}

	c.goSymTab, err = c.ReadTable()
	if err != nil {
		return 0, false, err
	}

	if c.IsPieBuildMode {
		addr, err := c.findPieSymbolAddr(GoTlsMasterSecretFunc)
		return addr, c.IsRegisterABI, err
	}
	addr, err := c.findSymbolAddr(GoTlsMasterSecretFunc)
	return addr, c.IsRegisterABI, err
}

// NewKeylogDecoder returns the decoder the gotls module uses for the
// mastersecret_go_events map, so the monitor decodes Go TLS secrets
// identically.
func NewKeylogDecoder() domain.EventDecoder {
	return &masterSecretEventDecoder{}
}
