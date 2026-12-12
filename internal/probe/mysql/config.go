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

package mysql

import (
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/errors"
)

// MysqlVersion represents the MySQL/MariaDB server version
type MysqlVersion uint8

const (
	MysqlVersionUnknown MysqlVersion = iota
	MysqlVersion56
	MysqlVersion57
	MysqlVersion80
)

// String returns the string representation of the MySQL version
func (v MysqlVersion) String() string {
	switch v {
	case MysqlVersion56:
		return "MySQL 5.6"
	case MysqlVersion57:
		return "MySQL 5.7"
	case MysqlVersion80:
		return "MySQL 8.0"
	default:
		return "Unknown"
	}
}

// dispatchCommandPattern matches the mangled dispatch_command symbol of
// MySQL/MariaDB, e.g. _Z16dispatch_command19enum_server_commandP3THDPcjbb
// (5.6/MariaDB) or _Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command
// (5.7/8.0).
var dispatchCommandPattern = regexp.MustCompile(`\w+dispatch_command\w+`)

// ignoredFuncName is the placeholder function name used when the probe is
// attached by --offset instead of by symbol.
const ignoredFuncName = "[_IGNORE_]"

// Accepted values of the --mysql-version override.
const (
	VersionOverride56 = "56"
	VersionOverride57 = "57"
	VersionOverride80 = "80"
)

// Config holds the MySQL probe configuration
type Config struct {
	*config.BaseConfig

	// MySQL server binary path
	MysqlPath string

	// Function name to hook (dispatch_command variant)
	FuncName string

	// Function offset (if using offset instead of function name)
	Offset uint64

	// VersionOverride forces the hook ABI ("56", "57" or "80"). Empty means
	// auto-detect from the binary. It wins over detection.
	VersionOverride string

	// MySQL version detected
	Version MysqlVersion

	// Version string (e.g., "mysqld-5.7.35")
	VersionInfo string
}

// NewConfig creates a new MySQL probe configuration
func NewConfig() *Config {
	return &Config{
		BaseConfig:  config.NewBaseConfig(),
		Version:     MysqlVersionUnknown,
		VersionInfo: "",
	}
}

// Validate validates the MySQL probe configuration
func (c *Config) Validate() error {
	// Validate base configuration
	if err := c.BaseConfig.ValidateTextOutput(); err != nil {
		return err
	}

	override, err := parseVersionOverride(c.VersionOverride)
	if err != nil {
		return err
	}

	// Check if MySQL path is provided, if not, try to detect from PID
	if c.MysqlPath == "" || len(strings.TrimSpace(c.MysqlPath)) == 0 {
		// If PID is provided, try to detect binary path from it
		if c.GetPid() > 0 {
			if detectedPath, err := c.detectBinaryPathFromPid(c.GetPid()); err == nil && detectedPath != "" {
				c.MysqlPath = detectedPath
			}
		}

		// If still empty after detection attempt, return error
		if c.MysqlPath == "" || len(strings.TrimSpace(c.MysqlPath)) == 0 {
			return errors.NewConfigurationError(
				"MySQL path cannot be empty and cannot be auto-detected",
				fmt.Errorf("empty mysql path and no PID provided for auto-detection"),
			).WithContext("path", c.MysqlPath).WithContext("pid", fmt.Sprintf("%d", c.GetPid()))
		}
	}

	// Check if MySQL binary exists
	if _, err := os.Stat(c.MysqlPath); err != nil {
		if os.IsNotExist(err) {
			return errors.NewConfigurationError(
				"MySQL binary not found",
				err,
			).WithContext("path", c.MysqlPath)
		}
		return errors.NewConfigurationError(
			"Failed to stat MySQL binary",
			err,
		).WithContext("path", c.MysqlPath)
	}

	elfFile, err := elf.Open(c.MysqlPath)
	if err != nil {
		return errors.NewConfigurationError(
			"Failed to open MySQL binary as ELF",
			err,
		).WithContext("path", c.MysqlPath)
	}
	defer func() {
		_ = elfFile.Close()
	}()

	// Function selection: an explicit --funcname or --offset wins; otherwise
	// look up dispatch_command in the dynamic symbol table.
	userFunc := c.FuncName != "" && len(strings.TrimSpace(c.FuncName)) > 0
	if !userFunc {
		if c.Offset > 0 {
			c.FuncName = ignoredFuncName
			userFunc = true
		} else if err := c.detectFunction(elfFile); err != nil {
			return err
		}
	}

	// Version detection always runs so that --funcname/--offset keep the
	// right hook ABI. --mysql-version wins over detection.
	version, versionInfo := c.detectVersion(elfFile)
	if override != MysqlVersionUnknown {
		version = override
		versionInfo = fmt.Sprintf("%s (--mysql-version=%s)", override.String(), strings.TrimSpace(c.VersionOverride))
	}
	if version == MysqlVersionUnknown {
		if userFunc {
			return errors.NewConfigurationError(
				"Cannot determine MySQL version for --funcname/--offset; set --mysql-version=56|57|80",
				fmt.Errorf("no version string or dispatch_command symbol found in binary"),
			).WithContext("path", c.MysqlPath).
				WithContext("funcname", c.FuncName).
				WithContext("offset", fmt.Sprintf("0x%x", c.Offset))
		}
		// Auto-detected symbol but no version information: keep the
		// historical MySQL 5.6/MariaDB default.
		version = MysqlVersion56
		versionInfo = "mysqld-5.6"
	}
	c.Version = version
	c.VersionInfo = versionInfo

	return nil
}

// parseVersionOverride parses the --mysql-version value.
func parseVersionOverride(value string) (MysqlVersion, error) {
	switch strings.TrimSpace(value) {
	case "":
		return MysqlVersionUnknown, nil
	case VersionOverride56:
		return MysqlVersion56, nil
	case VersionOverride57:
		return MysqlVersion57, nil
	case VersionOverride80:
		return MysqlVersion80, nil
	default:
		return MysqlVersionUnknown, errors.NewConfigurationError(
			"Invalid --mysql-version value, expected 56, 57 or 80",
			fmt.Errorf("unsupported mysql version %q", value),
		).WithContext("mysql_version", value)
	}
}

// detectFunction looks up the dispatch_command function in the dynamic
// symbol table and stores it in FuncName.
func (c *Config) detectFunction(elfFile *elf.File) error {
	dynamicSymbols, err := elfFile.DynamicSymbols()
	if err != nil {
		return errors.NewConfigurationError(
			"Failed to read dynamic symbols",
			err,
		).WithContext("path", c.MysqlPath)
	}

	for _, sym := range dynamicSymbols {
		if dispatchCommandPattern.MatchString(sym.Name) {
			c.FuncName = sym.Name
			return nil
		}
	}

	return errors.NewConfigurationError(
		"Cannot find dispatch_command function in MySQL binary",
		fmt.Errorf("no matching function found"),
	).WithContext("path", c.MysqlPath)
}

// detectVersion determines the MySQL hook ABI of the binary. It first looks
// for a version string in .rodata, then infers the ABI from the
// dispatch_command signature (COM_DATA => 5.7+, otherwise 5.6/MariaDB). The
// configured FuncName is checked before the binary's symbol tables.
func (c *Config) detectVersion(elfFile *elf.File) (MysqlVersion, string) {
	if rodataSection := elfFile.Section(".rodata"); rodataSection != nil {
		if rodataData, err := rodataSection.Data(); err == nil {
			if version, versionInfo := c.detectMysqlVersion(rodataData); version != MysqlVersionUnknown {
				return version, versionInfo
			}
		}
	}

	if c.FuncName != "" && c.FuncName != ignoredFuncName {
		if version, versionInfo, ok := versionFromSymbol(c.FuncName); ok {
			return version, versionInfo
		}
	}

	if syms, err := elfFile.DynamicSymbols(); err == nil {
		for _, sym := range syms {
			if version, versionInfo, ok := versionFromSymbol(sym.Name); ok {
				return version, versionInfo
			}
		}
	}

	if syms, err := elfFile.Symbols(); err == nil {
		for _, sym := range syms {
			if version, versionInfo, ok := versionFromSymbol(sym.Name); ok {
				return version, versionInfo
			}
		}
	}

	return MysqlVersionUnknown, ""
}

// versionFromSymbol infers the hook ABI from a dispatch_command symbol name.
func versionFromSymbol(name string) (MysqlVersion, string, bool) {
	if !dispatchCommandPattern.MatchString(name) {
		return MysqlVersionUnknown, "", false
	}
	if strings.Contains(name, "COM_DATA") {
		// 5.7 and 8.0 share the same COM_DATA hook ABI.
		return MysqlVersion57, "mysqld-5.7+", true
	}
	return MysqlVersion56, "mysqld-5.6", true
}

// detectMysqlVersion detects the exact MySQL version from .rodata section.
// It looks for NUL-delimited strings of 8-15 bytes containing "mysqld-8."
// or "mysqld-5.7" and returns the first one found in section order.
func (c *Config) detectMysqlVersion(rodataData []byte) (MysqlVersion, string) {
	bestPos := -1
	bestVersion := MysqlVersionUnknown
	bestInfo := ""

	for _, candidate := range []struct {
		needle  []byte
		version MysqlVersion
	}{
		{needle: []byte("mysqld-8."), version: MysqlVersion80},
		{needle: []byte("mysqld-5.7"), version: MysqlVersion57},
	} {
		pos, info := findVersionString(rodataData, candidate.needle)
		if pos >= 0 && (bestPos < 0 || pos < bestPos) {
			bestPos = pos
			bestVersion = candidate.version
			bestInfo = info
		}
	}

	return bestVersion, bestInfo
}

// findVersionString returns the start offset and content of the first
// NUL-delimited string of 8-15 bytes that contains needle, or -1.
func findVersionString(data, needle []byte) (int, string) {
	from := 0
	for from < len(data) {
		idx := bytes.Index(data[from:], needle)
		if idx < 0 {
			return -1, ""
		}
		idx += from
		start := bytes.LastIndexByte(data[:idx], 0) + 1
		end := len(data)
		if rel := bytes.IndexByte(data[idx:], 0); rel >= 0 {
			end = idx + rel
		}
		if n := end - start; n >= 8 && n <= 15 {
			return start, string(data[start:end])
		}
		from = end + 1
	}
	return -1, ""
}

// detectBinaryPathFromPid attempts to detect the MySQL binary path from a process ID
func (c *Config) detectBinaryPathFromPid(pid uint64) (string, error) {
	// Read the /proc/<pid>/exe symlink to get the binary path
	exePath := fmt.Sprintf("/proc/%d/exe", pid)
	binaryPath, err := os.Readlink(exePath)
	if err != nil {
		return "", fmt.Errorf("failed to read exe symlink for PID %d: %w", pid, err)
	}

	// Verify it's a MySQL/MariaDB binary by checking the name
	baseName := strings.ToLower(binaryPath)
	if !strings.Contains(baseName, "mysqld") && !strings.Contains(baseName, "mariadbd") {
		return "", fmt.Errorf("PID %d does not appear to be a MySQL/MariaDB process (binary: %s)", pid, binaryPath)
	}

	return binaryPath, nil
}

// GetFuncName returns the function name to hook
func (c *Config) GetFuncName() string {
	return c.FuncName
}

// GetOffset returns the function offset
func (c *Config) GetOffset() uint64 {
	return c.Offset
}

// GetVersion returns the detected MySQL version
func (c *Config) GetVersion() MysqlVersion {
	return c.Version
}

// GetVersionInfo returns the version information string
func (c *Config) GetVersionInfo() string {
	return c.VersionInfo
}

// GetBinaryPath returns the MySQL binary path
func (c *Config) GetBinaryPath() string {
	return c.MysqlPath
}

// String returns a string representation of the configuration
func (c *Config) String() string {
	return fmt.Sprintf("MySQL Config(path=%s, func=%s, version=%s, versionInfo=%s, offset=%d)",
		c.MysqlPath, c.FuncName, c.Version.String(), c.VersionInfo, c.Offset)
}
