// Package kern guards source-level invariants in the eBPF probes that are not
// practical to exercise from a Go unit test.
package kern

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	pointerMaskRE = regexp.MustCompile(`(?m)^#define\s+OPENSSL_USER_POINTER_MASK\s+(0x[0-9a-fA-F]+)(?:ULL)?$`)
	rawUserReadRE = regexp.MustCompile(`\bbpf_probe_read_user\s*\(`)
	helperMacroRE = regexp.MustCompile(`(?m)^\s*#\s*define\s+bpf_probe_read_user\b`)
)

func readKernelSource(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "..", "kern", name)
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(contents)
}

func TestOpenSSLTaggedPointerMask(t *testing.T) {
	header := readKernelSource(t, "openssl_untag.h")
	match := pointerMaskRE.FindStringSubmatch(header)
	if match == nil {
		t.Fatal("OPENSSL_USER_POINTER_MASK is missing or not a hexadecimal constant")
	}
	mask, err := strconv.ParseUint(match[1], 0, 64)
	if err != nil {
		t.Fatalf("parse OPENSSL_USER_POINTER_MASK: %v", err)
	}

	tests := []struct {
		name    string
		pointer uint64
		want    uint64
	}{
		{name: "untagged", pointer: 0x0000006e8853ec8a, want: 0x0000006e8853ec8a},
		{name: "Android TBI tag", pointer: 0xb400006e8853ec8a, want: 0x0000006e8853ec8a},
		{name: "MTE tag", pointer: 0x0a00006e8853ec8a, want: 0x0000006e8853ec8a},
		{name: "highest untagged address", pointer: 0x00ffffffffffffff, want: 0x00ffffffffffffff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.pointer & mask; got != tt.want {
				t.Errorf("0x%016x & 0x%016x = 0x%016x, want 0x%016x", tt.pointer, mask, got, tt.want)
			}
		})
	}
}

func TestOpenSSLUserReadsUseExplicitUntaggedHelper(t *testing.T) {
	probeFiles := []string{
		"openssl.h",
		"openssl_masterkey.h",
		"openssl_masterkey_3.0.h",
		"openssl_masterkey_3.2.h",
	}
	for _, name := range probeFiles {
		t.Run(name, func(t *testing.T) {
			source := readKernelSource(t, name)
			if helperMacroRE.MatchString(source) {
				t.Fatal("must not redefine bpf_probe_read_user; call openssl_probe_read_user explicitly")
			}
			if rawUserReadRE.MatchString(source) {
				t.Fatal("raw bpf_probe_read_user call bypasses Android tagged-pointer normalization")
			}
			if !strings.Contains(source, "openssl_probe_read_user(") {
				t.Fatal("expected OpenSSL user-memory reads to use openssl_probe_read_user")
			}
		})
	}

	header := readKernelSource(t, "openssl_untag.h")
	if helperMacroRE.MatchString(header) {
		t.Fatal("openssl_untag.h must not redefine bpf_probe_read_user")
	}
	if got := len(rawUserReadRE.FindAllStringIndex(header, -1)); got != 1 {
		t.Fatalf("openssl_untag.h has %d raw user-memory reads, want exactly the helper implementation", got)
	}
	if !strings.Contains(header, "bpf_probe_read_user(dst, size, openssl_untag_user_pointer(src))") {
		t.Fatal("openssl_probe_read_user must normalize its source pointer before reading user memory")
	}
}

// OpenSSL 3.2+ shares the SSL header with QUIC objects. Only a successful
// type read identifying SSL_CONNECTION permits using the TLS layout.
func TestOpenSSLConnectionLayoutGuard(t *testing.T) {
	header := readKernelSource(t, "openssl.h")
	guard := regexp.MustCompile(`(?s)#ifdef SSL_ST_TYPE\s+int type;\s+return openssl_probe_read_user\(&type,[^;]*SSL_ST_TYPE\) == 0\s*&&\s*type == SSL_TYPE_SSL_CONNECTION;`)
	if !guard.MatchString(header) {
		t.Fatal("unreadable and non-connection SSL objects must fail the layout check")
	}

	// The hook still records the I/O buffer when it skips the TLS metadata.
	_, entry, ok := strings.Cut(header, "if (openssl_is_connection(ssl)) {")
	metadata, rest, end := strings.Cut(entry, "\n    }")
	if !ok || !end || !strings.Contains(metadata, "SSL_ST_VERSION") ||
		!strings.Contains(metadata, "process_SSL_bio(") || !strings.Contains(rest, "active_ssl_buf_t.buf = buf") {
		t.Fatal("guard both TLS metadata reads while keeping the I/O event")
	}

	key := readKernelSource(t, "openssl_masterkey_3.2.h")
	beforeFields, _, ok := strings.Cut(key, "SSL_CONNECTION_ST_VERSION")
	if !ok || !strings.Contains(beforeFields, "if (!openssl_is_connection(ssl_st_ptr)) {\n        return 0;") {
		t.Fatal("reject unsupported SSL objects before reading connection fields")
	}
}
