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
	"strings"
	"testing"
)

// TestOpenSSLNestedReadWriteKeepsOuterArgs pins the nesting bookkeeping of
// the SSL_read/SSL_write data probes. OpenSSL re-enters SSL_read from inside
// an application SSL_read/SSL_write (the QUIC TLS layer pumps post-handshake
// data with SSL_read(inner, NULL, 0); BIO_f_ssl chains call the inner SSL):
// the outer call must keep its arguments and only the outermost return may
// emit an event and delete the entry.
func TestOpenSSLNestedReadWriteKeepsOuterArgs(t *testing.T) {
	src := readKernelSource(t, "openssl.h")
	if !strings.Contains(src, "u32 depth;") {
		t.Errorf("struct active_ssl_buf must track the nesting depth")
	}
	entry := extractFunction(src, "static __always_inline int probe_entry_SSL(")
	if entry == "" {
		t.Fatal("probe_entry_SSL not found in kern/openssl.h")
	}
	lookup := strings.Index(entry, "bpf_map_lookup_elem(map, &current_pid_tgid)")
	update := strings.Index(entry, "bpf_map_update_elem(map, &current_pid_tgid")
	if lookup < 0 || update < 0 || lookup > update {
		t.Errorf("probe_entry_SSL must look up an outer call before recording its arguments")
	}
	for _, want := range []string{"outer->depth++", "active_ssl_buf_t.depth = 1;"} {
		if !strings.Contains(entry, want) {
			t.Errorf("probe_entry_SSL lacks %q (nested calls must not overwrite the outer arguments)", want)
		}
	}
	ret := extractFunction(src, "static __always_inline int probe_ret_SSL(")
	if ret == "" {
		t.Fatal("probe_ret_SSL not found in kern/openssl.h")
	}
	nested := strings.Index(ret, "active_ssl_buf_t->depth > 1")
	emit := strings.Index(ret, "process_SSL_data(")
	if nested < 0 || !strings.Contains(ret, "active_ssl_buf_t->depth--;") || nested > emit {
		t.Errorf("probe_ret_SSL must return early on nested returns, before emitting or deleting the outer arguments")
	}
}
