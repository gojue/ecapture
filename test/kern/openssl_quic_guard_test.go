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

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestOpenSSLQuicObjectGuard pins the contract that keeps OpenSSL >= 3.2 QUIC
// objects (ssl_st.type != SSL_TYPE_SSL_CONNECTION) away from the
// SSL_CONNECTION_ST_* offsets and routes them to their inner TLS connection:
// openssl_ssl_type reads SSL_ST_TYPE (present only in 3.2+ assets),
// openssl_resolve_tls_connection follows qc->tls (QUIC_CONN_ST_TLS) and
// xso->conn (QUIC_XSO_ST_CONN) under #ifdef, both the data entry probe and
// the 3.2+ master-key probe go through it, every 3.2+ asset provides the
// offsets, no older asset defines them, and the offset generators emit them.
func TestOpenSSLQuicObjectGuard(t *testing.T) {
	opensslH := readKernelSource(t, "openssl.h")
	for _, want := range []string{
		"#define SSL_TYPE_SSL_CONNECTION 0",
		"#define SSL_TYPE_QUIC_CONNECTION 1",
		"#define SSL_TYPE_QUIC_XSO 2",
		"static __always_inline int openssl_ssl_type(void *ssl)",
		"static __always_inline void *openssl_resolve_tls_connection(void *ssl)",
	} {
		if !strings.Contains(opensslH, want) {
			t.Errorf("kern/openssl.h lacks %q", want)
		}
	}
	typeFn := extractFunction(opensslH, "static __always_inline int openssl_ssl_type(")
	typeRE := regexp.MustCompile(`(?s)#ifdef SSL_ST_TYPE.*?openssl_probe_read_user\(&type, sizeof\(type\), \(void \*\)\(\(uintptr_t\)ssl \+ SSL_ST_TYPE\)\).*?return type;.*?#else.*?return SSL_TYPE_SSL_CONNECTION;.*?#endif`)
	if !typeRE.MatchString(typeFn) {
		t.Errorf("openssl_ssl_type must read ssl_st.type through openssl_probe_read_user under #ifdef SSL_ST_TYPE and default to a TLS connection otherwise")
	}
	resolve := extractFunction(opensslH, "static __always_inline void *openssl_resolve_tls_connection(")
	if resolve == "" {
		t.Fatal("openssl_resolve_tls_connection not found in kern/openssl.h")
	}
	for _, want := range []string{
		"#ifdef QUIC_XSO_ST_CONN",
		"type == SSL_TYPE_QUIC_XSO",
		"(uintptr_t)ssl + QUIC_XSO_ST_CONN",
		"#ifdef QUIC_CONN_ST_TLS",
		"type == SSL_TYPE_QUIC_CONNECTION",
		"(uintptr_t)ssl + QUIC_CONN_ST_TLS",
		"openssl_ssl_type(tls) != SSL_TYPE_SSL_CONNECTION",
	} {
		if !strings.Contains(resolve, want) {
			t.Errorf("openssl_resolve_tls_connection lacks %q", want)
		}
	}
	if strings.Count(resolve, "return NULL;") < 3 {
		t.Errorf("openssl_resolve_tls_connection must fail closed (NULL) when offsets are missing or pointers unreadable")
	}
	entry := extractFunction(opensslH, "static __always_inline int probe_entry_SSL(")
	if entry == "" {
		t.Fatal("probe_entry_SSL not found in kern/openssl.h")
	}
	for _, want := range []string{
		"void *tls = openssl_resolve_tls_connection(ssl);",
		"int is_tls = (tls == ssl);",
		"(uintptr_t)tls + SSL_ST_VERSION",
		"if (is_tls) {",
	} {
		if !strings.Contains(entry, want) {
			t.Errorf("probe_entry_SSL lacks %q", want)
		}
	}
	if strings.Contains(entry, "(uintptr_t)ssl + SSL_ST_VERSION") {
		t.Errorf("probe_entry_SSL must read the version from the resolved TLS connection, not from the raw SSL object")
	}

	mk := readKernelSource(t, "openssl_masterkey_3.2.h")
	if !strings.Contains(mk, "void *tls_st_ptr = openssl_resolve_tls_connection(ssl_st_ptr);") ||
		!strings.Contains(mk, "ssl_st_ptr = tls_st_ptr;") {
		t.Errorf("kern/openssl_masterkey_3.2.h must resolve the SSL_CONNECTION before reading SSL_CONNECTION_ST_* fields")
	}
	if strings.Contains(mk, "#define SSL_TYPE_") {
		t.Errorf("SSL_TYPE_* constants belong to kern/openssl.h only")
	}

	for _, gen := range []string{"openssl_3_2_0_offset.c", "openssl_3_5_0_offset.c"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "utils", gen))
		if err != nil {
			t.Fatalf("read %s: %v", gen, err)
		}
		for _, want := range []string{"X(ssl_st, type)", "X(quic_conn_st, tls)", "X(quic_xso_st, conn)"} {
			if !strings.Contains(string(b), want) {
				t.Errorf("utils/%s does not emit %s", gen, want)
			}
		}
	}

	root := filepath.Join("..", "..", "kern")
	sources, err := filepath.Glob(filepath.Join(root, "openssl_*_kern.c"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("no openssl kernel sources found: %v", err)
	}
	offsetRE := func(name string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)^#define ` + name + `\s+0x[0-9a-fA-F]+`)
	}
	required := map[string]*regexp.Regexp{
		"SSL_ST_TYPE":      offsetRE("SSL_ST_TYPE"),
		"QUIC_CONN_ST_TLS": offsetRE("QUIC_CONN_ST_TLS"),
		"QUIC_XSO_ST_CONN": offsetRE("QUIC_XSO_ST_CONN"),
	}
	modern := 0
	for _, src := range sources {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		s := string(b)
		uses32 := strings.Contains(s, `#include "openssl_masterkey_3.2.h"`)
		for name, re := range required {
			has := re.MatchString(s)
			switch {
			case uses32 && !has:
				t.Errorf("%s includes openssl_masterkey_3.2.h but does not define %s", filepath.Base(src), name)
			case !uses32 && has:
				t.Errorf("%s defines %s but is not an OpenSSL >= 3.2 asset", filepath.Base(src), name)
			}
		}
		if uses32 {
			modern++
			a := strings.Index(s, `#include "openssl.h"`)
			b32 := strings.Index(s, `#include "openssl_masterkey_3.2.h"`)
			if a < 0 || a > b32 {
				t.Errorf("%s must include openssl.h before openssl_masterkey_3.2.h", filepath.Base(src))
			}
		}
	}
	if modern == 0 {
		t.Fatal("no OpenSSL >= 3.2 asset found")
	}
}
