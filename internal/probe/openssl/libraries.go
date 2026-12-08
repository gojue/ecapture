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
	"os"
)

// LibraryInfo describes one detected OpenSSL/BoringSSL library. Validate
// fills Config.Libraries with one entry per library only when several
// libraries are configured; a single library keeps using the legacy
// single-library fields of Config.
type LibraryInfo struct {
	Path                string   `json:"path"`
	SslVersion          string   `json:"sslversion"`
	SslBpfFile          string   `json:"sslbpffile"`
	IsBoringSSL         bool     `json:"isboringssl"`
	BoringSSLKeylogAddr uint64   `json:"boringssl_keylog_addr"`
	MasterHookFuncs     []string `json:"masterhookfuncs"`

	boringSSLKeylogErr string // Detection error retained for fallback diagnostics
}

// libraryGroup bundles the libraries that share one eBPF asset. Each group is
// served by one eBPF manager.
type libraryGroup struct {
	asset     string
	libraries []LibraryInfo
}

// groupLibrariesByAsset groups libraries by eBPF asset, preserving the order
// in which each asset first appears.
func groupLibrariesByAsset(libs []LibraryInfo) []libraryGroup {
	groups := make([]libraryGroup, 0, len(libs))
	index := make(map[string]int, len(libs))
	for _, lib := range libs {
		if lib.SslBpfFile == "" {
			continue
		}
		i, ok := index[lib.SslBpfFile]
		if !ok {
			index[lib.SslBpfFile] = len(groups)
			groups = append(groups, libraryGroup{asset: lib.SslBpfFile, libraries: []LibraryInfo{lib}})
			continue
		}
		groups[i].libraries = append(groups[i].libraries, lib)
	}
	return groups
}

// requestedLibraryPaths merges OpensslPath and OpensslPaths (in that order)
// and removes duplicates. Several distinct paths are also compared by file
// identity, so a symlink and its target attach once. A missing path among
// several is an error; a single path is checked later by detectOpenSSL, as
// before repeatable --libssl existed.
func (c *Config) requestedLibraryPaths() ([]string, error) {
	paths := make([]string, 0, len(c.OpensslPaths)+1)
	seen := make(map[string]bool, len(c.OpensslPaths)+1)
	for _, path := range append([]string{c.OpensslPath}, c.OpensslPaths...) {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		paths = append(paths, path)
	}
	if len(paths) < 2 {
		return paths, nil
	}

	unique := make([]string, 0, len(paths))
	infos := make([]os.FileInfo, 0, len(paths))
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("openssl path not found: %w", err)
		}
		duplicate := false
		for _, other := range infos {
			if os.SameFile(info, other) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		infos = append(infos, info)
		unique = append(unique, path)
	}
	return unique, nil
}

// detectLibraries detects every library of a multi-library configuration.
// The legacy single-library detection fields stay empty: each library
// carries its own result in Libraries.
func (c *Config) detectLibraries(paths []string) error {
	if c.SslVersion != "" {
		return fmt.Errorf("--ssl_version (%q) applies to a single library and cannot be combined with %d --libssl libraries; their versions are detected separately", c.SslVersion, len(paths))
	}
	libraries := make([]LibraryInfo, 0, len(paths))
	for _, path := range paths {
		lib, err := c.detectLibrary(path)
		if err != nil {
			return err
		}
		libraries = append(libraries, lib)
	}
	c.OpensslPath = ""
	c.OpensslPaths = paths
	c.Libraries = libraries
	c.SslBpfFile = ""
	c.IsBoringSSL = false
	c.BoringSSLKeylogAddr = 0
	c.MasterHookFuncs = nil
	c.boringSSLKeylogErr = ""
	return nil
}

// detectLibrary runs the single-library detection sequence of Validate
// (detectOpenSSL, detectOS, getSslBpfFile, validateConfig) for one path on a
// scratch configuration, so path-based BoringSSL detection and Android
// version handling behave exactly as with one --libssl.
func (c *Config) detectLibrary(path string) (LibraryInfo, error) {
	d := &Config{OpensslPath: path, IsAndroid: c.IsAndroid, AndroidVer: c.AndroidVer}
	if err := d.detectOpenSSL(); err != nil {
		return LibraryInfo{}, err
	}
	if err := d.detectOS(); err != nil {
		return LibraryInfo{}, fmt.Errorf("openssl version detection failed for %s: %w", path, err)
	}
	if err := d.getSslBpfFile(path, ""); err != nil {
		return LibraryInfo{}, fmt.Errorf("openssl bpf file detection failed for %s: %w", path, err)
	}
	if err := d.validateConfig(); err != nil {
		return LibraryInfo{}, fmt.Errorf("%s: %w", path, err)
	}
	c.IsAndroid, c.AndroidVer = d.IsAndroid, d.AndroidVer
	return LibraryInfo{
		Path:            path,
		SslVersion:      d.SslVersion,
		SslBpfFile:      d.SslBpfFile,
		IsBoringSSL:     d.IsBoringSSL,
		MasterHookFuncs: d.MasterHookFuncs,
	}, nil
}

// resolveBoringSSLKeylogAddrs resolves BoringSSL's internal ssl_log_secret
// offset for every BoringSSL library of a multi-library configuration.
func (c *Config) resolveBoringSSLKeylogAddrs() {
	for i := range c.Libraries {
		lib := &c.Libraries[i]
		lib.BoringSSLKeylogAddr, lib.boringSSLKeylogErr = 0, ""
		if !lib.IsBoringSSL {
			continue
		}
		address, err := findBoringSSLKeylogAddress(lib.Path)
		if err != nil {
			lib.boringSSLKeylogErr = err.Error()
			continue
		}
		lib.BoringSSLKeylogAddr = address
	}
}

// multipleLibraries reports whether Validate configured several libraries.
func (c *Config) multipleLibraries() bool {
	return len(c.Libraries) > 1
}

// libraries returns the libraries to attach: Libraries when several are
// configured, otherwise one entry built from the single-library fields.
func (c *Config) libraries() []LibraryInfo {
	if c.multipleLibraries() {
		return c.Libraries
	}
	return []LibraryInfo{{
		Path:                c.OpensslPath,
		SslVersion:          c.SslVersion,
		SslBpfFile:          c.SslBpfFile,
		IsBoringSSL:         c.IsBoringSSL,
		BoringSSLKeylogAddr: c.BoringSSLKeylogAddr,
		MasterHookFuncs:     c.MasterHookFuncs,
		boringSSLKeylogErr:  c.boringSSLKeylogErr,
	}}
}
