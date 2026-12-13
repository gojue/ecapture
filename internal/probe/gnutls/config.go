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

package gnutls

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gojue/ecapture/v2/internal/config"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/output/writers"
	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

var gnuTLSVersionAssets = map[string]string{
	"3.6.12": "gnutls_3_6_12_kern.o",
	"3.6.13": "gnutls_3_6_13_kern.o",
	"3.6.14": "gnutls_3_6_13_kern.o",
	"3.6.15": "gnutls_3_6_13_kern.o",
	"3.6.16": "gnutls_3_6_13_kern.o",
	"3.7.0":  "gnutls_3_7_0_kern.o",
	"3.7.1":  "gnutls_3_7_0_kern.o",
	"3.7.2":  "gnutls_3_7_0_kern.o",
	"3.7.3":  "gnutls_3_7_3_kern.o",
	"3.7.4":  "gnutls_3_7_3_kern.o",
	"3.7.5":  "gnutls_3_7_3_kern.o",
	"3.7.6":  "gnutls_3_7_3_kern.o",
	"3.7.7":  "gnutls_3_7_7_kern.o",
	"3.7.8":  "gnutls_3_7_7_kern.o",
	"3.7.9":  "gnutls_3_7_7_kern.o",
	"3.7.10": "gnutls_3_7_7_kern.o",
	"3.7.11": "gnutls_3_7_7_kern.o",
	"3.8.0":  "gnutls_3_7_7_kern.o",
	"3.8.1":  "gnutls_3_7_7_kern.o",
	"3.8.2":  "gnutls_3_7_7_kern.o",
	"3.8.3":  "gnutls_3_7_7_kern.o",
	"3.8.4":  "gnutls_3_8_4_kern.o",
	"3.8.5":  "gnutls_3_8_4_kern.o",
	"3.8.6":  "gnutls_3_8_4_kern.o",
	"3.8.7":  "gnutls_3_8_7_kern.o",
	"3.8.8":  "gnutls_3_8_7_kern.o",
	"3.8.9":  "gnutls_3_8_7_kern.o",
	"3.8.10": "gnutls_3_8_10_kern.o",
	"3.8.11": "gnutls_3_8_11_kern.o",
	"3.8.12": "gnutls_3_8_11_kern.o",
	"3.8.13": "gnutls_3_8_11_kern.o",
}

// gnuTLSBackportAssets maps a distribution build whose struct layout differs
// from the upstream release it reports to its eBPF asset. Keys are
// "<release>@<distro tag>" (e.g. "3.8.9@el10"); the tag comes from the RPM
// package metadata note embedded in the library, so upstream builds of the
// same release keep resolving through gnuTLSVersionAssets.
var gnuTLSBackportAssets = map[string]string{
	// RHEL 10 backported the upstream 3.8.10 internals_st growth
	// (client_hello_exts) with a smaller array, so its TLS 1.3 key offsets
	// are unique to the el10 build.
	"3.8.9@el10": "gnutls_3_8_9_el10_kern.o",
}

// assetForVersion resolves the eBPF asset for an asset key. Distribution
// backport entries win over the upstream release table.
func assetForVersion(version string) (string, bool) {
	if asset, ok := gnuTLSBackportAssets[version]; ok {
		return asset, true
	}
	asset, ok := gnuTLSVersionAssets[version]
	return asset, ok
}

// Default library paths to search for GnuTLS
var defaultGnuTLSPaths = []string{
	"/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
	"/usr/lib64/libgnutls.so.30",
	"/usr/lib/libgnutls.so.30",
	"/usr/lib/aarch64-linux-gnu/libgnutls.so.30",
	"/usr/lib/loongarch64-linux-gnu/libgnutls.so.30",
	"/lib/x86_64-linux-gnu/libgnutls.so.30",
	"/lib/aarch64-linux-gnu/libgnutls.so.30",
	"/lib/loongarch64-linux-gnu/libgnutls.so.30",
	"/lib64/libgnutls.so.30",
	"/lib/libgnutls.so.30",
}

// Config extends BaseConfig with GnuTLS-specific configuration.
type Config struct {
	*config.BaseConfig
	config.DecryptConfig
	config.CaptureInterfaceConfig
	GnutlsPath string `json:"gnutlspath"` // Path to libgnutls.so
	GnuVersion string `json:"gnuversion"` // Detected or --ssl_version GnuTLS version
	// AssetVersion is the key whose asset is used: GnuVersion, or
	// "<release>@<distro tag>" for a distribution backport build.
	AssetVersion string `json:"asset_version"`

	// Capture mode configuration
	CaptureMode string `json:"capturemode"` // "text", "keylog", or "pcap"
	TextSource  string `json:"text_source"` // "hook" or "pcapng"; empty defaults to pcapng in text mode
	KeylogFile  string `json:"keylogfile"`  // Path to keylog file (for keylog mode)

	// Pcap mode configuration
	PcapFile   string `json:"pcapfile"`   // Path to pcap/pcapng file (for pcap mode)
	PcapFilter string `json:"pcapfilter"` // BPF filter expression (for pcap mode)

	// versionDetected records that GnuVersion came from the library rather
	// than from an explicit --ssl_version/JSON value, so repeated Validate
	// calls keep resolving distribution backport builds.
	versionDetected bool
}

// NewConfig creates a new GnuTLS probe configuration.
func NewConfig() *Config {
	return &Config{
		BaseConfig:  config.NewBaseConfig(),
		CaptureMode: handlers.ModeText, // Default to text mode
	}
}

// assetVersion returns the key used for asset selection. Before Validate has
// resolved AssetVersion it falls back to GnuVersion.
func (c *Config) assetVersion() string {
	if c.AssetVersion != "" {
		return c.AssetVersion
	}
	return c.GnuVersion
}

// IsSupportedVersion reports whether the configuration resolves to a GnuTLS asset.
func (c *Config) IsSupportedVersion() bool {
	_, ok := assetForVersion(c.assetVersion())
	return ok
}

// GetBPFFileName returns the BPF bytecode filename for the resolved GnuTLS asset.
func (c *Config) GetBPFFileName() string {
	asset, _ := assetForVersion(c.assetVersion())
	return asset
}

// Bytes serializes the configuration to JSON.
func (c *Config) Bytes() []byte {
	b, err := json.Marshal(c)
	if err != nil {
		return []byte{}
	}
	return b
}

// Validate validates the GnuTLS configuration.
func (c *Config) Validate() error {
	if err := c.BaseConfig.Validate(); err != nil {
		return errors.NewConfigurationError("gnutls config validation failed", err)
	}
	// Detect GnuTLS library
	if err := c.detectGnuTLS(); err != nil {
		return err
	}

	// Preserve an explicitly configured version and avoid repeating ELF scans
	// when Validate is called by both the CLI and BaseProbe.Initialize.
	if c.GnuVersion == "" {
		if err := c.detectVersion(); err != nil {
			return err
		}
		c.versionDetected = true
	}
	c.resolveAssetVersion()

	// Validate that the detected version is supported
	if !c.IsSupportedVersion() {
		return errors.New(errors.ErrCodeConfiguration,
			fmt.Sprintf("unsupported GnuTLS version: %s (supported: 3.6.12-3.6.16, 3.7.0-3.7.11, 3.8.0-3.8.13)", c.GnuVersion))
	}

	// Validate capture mode
	if err := c.validateCaptureMode(); err != nil {
		return err
	}

	return nil
}

// resolveAssetVersion sets AssetVersion from GnuVersion. A version detected
// from the library may belong to a distribution build whose struct layout was
// backported ahead of upstream, so the package metadata note is checked for a
// matching gnuTLSBackportAssets entry first. An explicit --ssl_version is
// honored as-is. The result is deterministic, keeping Validate idempotent.
func (c *Config) resolveAssetVersion() {
	c.AssetVersion = c.GnuVersion
	if !c.versionDetected {
		return
	}
	if tag := readGnuTLSDistroTag(c.GnutlsPath); tag != "" {
		if key := c.GnuVersion + "@" + tag; gnuTLSBackportAssets[key] != "" {
			c.AssetVersion = key
		}
	}
}

// validateCaptureMode validates the capture mode configuration.
func (c *Config) validateCaptureMode() error {
	mode := strings.ToLower(c.CaptureMode)
	source, err := handlers.NormalizeTextSource(mode, c.TextSource)
	if err != nil {
		return err
	}
	c.TextSource = source
	if err := c.ValidateDecryptOptions(c.TextSource == handlers.TextSourcePcapng); err != nil {
		return err
	}
	if err := writers.ValidateCaptureArtifacts(mode, c.KeylogFile, c.PcapFile); err != nil {
		return err
	}

	switch mode {
	case handlers.ModeText, "":
		c.CaptureMode = handlers.ModeText
		if c.TextSource == handlers.TextSourcePcapng {
			return c.validatePcapngTextSource()
		}
		c.EventCollectorAddr = ""
		return nil
	case handlers.ModeKeylog, handlers.ModeKey:
		c.CaptureMode = handlers.ModeKeylog
		c.EventCollectorAddr = c.KeylogFile
		return nil
	case handlers.ModePcap, handlers.ModePcapng:
		c.CaptureMode = handlers.ModePcapng
		if err := c.SetDefaultIfname(); err != nil {
			return err
		}
		c.EventCollectorAddr = c.PcapFile

		if err := c.validateNetworkInterface(); err != nil {
			return err
		}

		if err := c.checkTCSupport(); err != nil {
			return err
		}

		return nil
	default:
		return fmt.Errorf("unsupported capture mode: %s (supported: text, keylog, pcap)", mode)
	}
}

func (c *Config) validatePcapngTextSource() error {
	if err := c.SetDefaultIfname(); err != nil {
		return err
	}
	c.EventCollectorAddr = ""
	if err := c.validateNetworkInterface(); err != nil {
		return err
	}
	return c.checkTCSupport()
}

// detectGnuTLS locates the GnuTLS library.
func (c *Config) detectGnuTLS() error {
	if c.GnutlsPath != "" {
		if _, err := os.Stat(c.GnutlsPath); err != nil {
			return fmt.Errorf("gnutls path not found: %w", err)
		}
		return nil
	}

	for _, path := range defaultGnuTLSPaths {
		if _, err := os.Stat(path); err == nil {
			c.GnutlsPath = path
			return nil
		}
	}

	return errors.New(errors.ErrCodeConfiguration,
		"GnuTLS library not found in default paths")
}

// detectVersion detects the GnuTLS version from the library.
func (c *Config) detectVersion() error {
	version, err := readGnuTLSVersion(c.GnutlsPath)
	if err != nil {
		return fmt.Errorf("failed to detect GnuTLS version: %w", err)
	}

	c.GnuVersion = version
	return nil
}

// readGnuTLSVersion reads GnuTLS version from the library's .rodata section.
func readGnuTLSVersion(binaryPath string) (string, error) {
	f, err := os.OpenFile(binaryPath, os.O_RDONLY, os.ModePerm)
	if err != nil {
		return "", fmt.Errorf("cannot open %s: %w", binaryPath, err)
	}
	defer func() {
		_ = f.Close()
	}()

	r, err := elf.NewFile(f)
	if err != nil {
		return "", fmt.Errorf("parse ELF file %s failed: %w", binaryPath, err)
	}
	defer func() {
		_ = r.Close()
	}()

	switch r.FileHeader.Machine {
	case elf.EM_X86_64, elf.EM_AARCH64, elf.EM_LOONGARCH:
	default:
		return "", fmt.Errorf("unsupported architecture: %s", r.FileHeader.Machine.String())
	}

	s := r.Section(".rodata")
	if s == nil {
		return "", fmt.Errorf("cannot find .rodata section in %s", binaryPath)
	}

	sectionOffset := int64(s.Offset)
	sectionSize := s.Size

	_, err = f.Seek(sectionOffset, 0)
	if err != nil {
		return "", err
	}

	rex, err := regexp.Compile(`Enabled GnuTLS ([0-9\.]+) logging`)
	if err != nil {
		return "", err
	}

	buf := make([]byte, 1024*1024)
	totalRead := 0

	for totalRead < int(sectionSize) {
		readCount, err := f.Read(buf)
		if err != nil || readCount == 0 {
			break
		}

		match := rex.FindSubmatch(buf[:readCount])
		if len(match) == 2 {
			return string(match[1]), nil
		}

		totalRead += readCount - 32
		if _, err = f.Seek(sectionOffset+int64(totalRead), 0); err != nil {
			break
		}
	}

	return "", fmt.Errorf("GnuTLS version string not found in %s", binaryPath)
}

// FDO packaging metadata note (systemd's "package metadata for executable
// files" specification), embedded by RPM-based distributions.
const (
	fdoPackagingMetadataNoteType = 0xCAFE1A7E
	fdoNoteOwner                 = "FDO"
)

// packageMetadata is the JSON payload of the FDO packaging metadata note.
type packageMetadata struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// rpmDistroTagPattern extracts the distribution tag of an RPM release, e.g.
// "el10" from "3.8.9-9.el10" or "3.8.9-11.el10_0".
var rpmDistroTagPattern = regexp.MustCompile(`\.(el\d+)(?:_\d+)?(?:\.|$)`)

// readGnuTLSDistroTag reads the RPM package metadata note embedded in the
// library and returns the distribution tag of its package release (e.g.
// "el10" for "3.8.9-9.el10"). It returns "" when the note is absent, for
// example on non-RPM distributions, or malformed.
func readGnuTLSDistroTag(binaryPath string) string {
	f, err := elf.Open(binaryPath)
	if err != nil {
		return ""
	}
	defer func() {
		_ = f.Close()
	}()

	s := f.Section(".note.package")
	if s == nil {
		return ""
	}
	data, err := s.Data()
	if err != nil {
		return ""
	}
	return distroTagFromPackageNote(data, f.ByteOrder)
}

// distroTagFromPackageNote walks the ELF notes in data and returns the
// distribution tag of the first FDO packaging metadata note of an RPM
// package. Truncated or malformed notes yield "".
func distroTagFromPackageNote(data []byte, order binary.ByteOrder) string {
	for len(data) >= 12 {
		nameSize := uint64(order.Uint32(data[0:4]))
		descSize := uint64(order.Uint32(data[4:8]))
		noteType := order.Uint32(data[8:12])
		data = data[12:]
		nameEnd := (nameSize + 3) &^ 3
		descEnd := (descSize + 3) &^ 3
		if uint64(len(data)) < nameEnd+descEnd {
			return ""
		}
		name := string(bytes.TrimRight(data[:nameSize], "\x00"))
		// The RPM note pads the JSON payload with NUL bytes inside descsz.
		desc := bytes.TrimRight(data[nameEnd:nameEnd+descSize], "\x00")
		data = data[nameEnd+descEnd:]

		if noteType != fdoPackagingMetadataNoteType || name != fdoNoteOwner {
			continue
		}
		var meta packageMetadata
		if err := json.Unmarshal(desc, &meta); err != nil {
			return ""
		}
		if meta.Type != "rpm" {
			return ""
		}
		return distroTagFromPackageVersion(meta.Version)
	}
	return ""
}

// distroTagFromPackageVersion extracts the distribution tag from an RPM
// version-release string (e.g. "el10" from "3.8.9-9.el10"). It returns ""
// when no recognized tag is present.
func distroTagFromPackageVersion(pkgVersion string) string {
	match := rpmDistroTagPattern.FindStringSubmatch(pkgVersion)
	if len(match) != 2 {
		return ""
	}
	return match[1]
}

// validateNetworkInterface checks if the specified network interface exists.
func (c *Config) validateNetworkInterface() error {
	if c.Ifname == "" {
		return nil
	}

	iface, err := net.InterfaceByName(c.Ifname)
	if err != nil {
		return fmt.Errorf("network interface '%s' not found: %w", c.Ifname, err)
	}

	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("network interface '%s' is not up", c.Ifname)
	}

	return nil
}

// checkTCSupport checks if the system supports TC (Traffic Control) classifier.
func (c *Config) checkTCSupport() error {
	if _, err := os.Stat("/proc/sys/net/core"); os.IsNotExist(err) {
		return fmt.Errorf("system networking support not available: /proc/sys/net/core not found")
	}

	if _, err := os.Stat("/sys/class/net"); os.IsNotExist(err) {
		return fmt.Errorf("network device management not available: /sys/class/net not found")
	}

	ifacePath := filepath.Join("/sys/class/net", c.Ifname)
	if _, err := os.Stat(ifacePath); os.IsNotExist(err) {
		return fmt.Errorf("network interface '%s' not found in sysfs", c.Ifname)
	}

	return nil
}

// GetCaptureMode returns the normalized captured-event representation.
func (c *Config) GetCaptureMode() string {
	return c.CaptureMode
}

func (c *Config) GetTextSource() string { return c.TextSource }
