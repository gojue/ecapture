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

import "testing"

func TestDowngradeOpensslVersionNumeric(t *testing.T) {
	tests := []struct {
		ver, soPath, want string
		wantFound         bool
	}{
		// Two-digit patch releases used to pick the lexicographically closest
		// key (3.2.1 / 3.3.1) instead of the closest lower version.
		{"openssl 3.2.10", "", "openssl_3_2_4_kern.o", true},
		{"openssl 3.3.10", "", "openssl_3_3_3_kern.o", true},
		{"openssl 3.4.10", "", "openssl_3_4_1_kern.o", true},
		{"openssl 3.0.23", "", "openssl_3_0_0_kern.o", true},
		{"openssl 3.6.9", "", "openssl_3_5_0_kern.o", true},
		{"openssl 4.0.9", "", "openssl_3_5_0_kern.o", true},
		{"openssl 1.1.1zz", "", "openssl_1_1_1j_kern.o", true},
		// A series without a mapped release is never matched against another
		// one: it takes the default asset of the library path.
		{"openssl 3.7.0", "/lib/libssl.so.3", "openssl_3_0_0_kern.o", false},
		{"openssl 4.1.0", "/lib/libssl.so.3", "openssl_3_0_0_kern.o", false},
		{"openssl 5.0.0", "/lib/libssl.so.3", "openssl_3_0_0_kern.o", false},
		{"openssl 1.1.2a", "/lib/libssl.so.1.1", "openssl_1_1_1j_kern.o", false},
		{"openssl 0.9.8", "/lib/libssl.so.1.1", "openssl_1_1_1j_kern.o", false},
		{"boringssl_a_99", "/lib/libssl.so.3", "openssl_3_0_0_kern.o", false},
	}
	for _, tt := range tests {
		t.Run(tt.ver+" "+tt.soPath, func(t *testing.T) {
			c := &Config{}
			got, found := c.downgradeOpensslVersion(tt.ver, tt.soPath)
			if got != tt.want || found != tt.wantFound {
				t.Errorf("got (%q, %v), want (%q, %v)", got, found, tt.want, tt.wantFound)
			}
		})
	}
}

// Every mapped version must select its own entry: the series restriction may
// only affect versions that have no explicit mapping.
func TestDowngradeOpensslVersionKeepsExplicitMappings(t *testing.T) {
	for key, want := range sslVersionBpfMap {
		if _, ok := parseOpenSSLVersion(key); !ok {
			continue
		}
		c := &Config{}
		if got, found := c.downgradeOpensslVersion(key, ""); !found || got != want {
			t.Errorf("%s: got (%q, %v), want (%q, true)", key, got, found, want)
		}
	}
}

func TestParseOpenSSLVersion(t *testing.T) {
	tests := []struct {
		in   string
		want opensslVersion
		ok   bool
	}{
		{"openssl 1.1.1j", opensslVersion{1, 1, 1, "j"}, true},
		{"openssl 3.0.12", opensslVersion{3, 0, 12, ""}, true},
		{"OpenSSL 3.2.10", opensslVersion{3, 2, 10, ""}, true},
		{"openssl 1.1.1zz", opensslVersion{1, 1, 1, "zz"}, true},
		{"boringssl_a_13", opensslVersion{}, false},
		{"linux_default_3_0", opensslVersion{}, false},
		{"openssl 3.0", opensslVersion{}, false},
		{"openssl 3.x.1", opensslVersion{}, false},
		{"openssl 1a.1.1", opensslVersion{}, false},
		{"openssl 1.1.1J", opensslVersion{1, 1, 1, "j"}, true},
		{"openssl 1.1.1-dev", opensslVersion{}, false},
		{"", opensslVersion{}, false},
	}
	for _, tt := range tests {
		got, ok := parseOpenSSLVersion(tt.in)
		if ok != tt.ok || got != tt.want {
			t.Errorf("parseOpenSSLVersion(%q) = %+v,%v want %+v,%v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
	order := []string{"openssl 1.1.1", "openssl 1.1.1j", "openssl 1.1.1z", "openssl 1.1.1za", "openssl 3.2.4", "openssl 3.2.10", "openssl 4.0.0"}
	for i := 1; i < len(order); i++ {
		a, _ := parseOpenSSLVersion(order[i-1])
		b, _ := parseOpenSSLVersion(order[i])
		if !a.less(b) || b.less(a) {
			t.Errorf("want %s < %s", order[i-1], order[i])
		}
	}
}
