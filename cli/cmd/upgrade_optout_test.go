// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import "testing"

func TestUpgradeCheckDisabled(t *testing.T) {
	tests := []struct {
		name string
		flag bool
		env  string
		want bool
	}{
		{"default", false, "", false},
		{"flag", true, "", true},
		{"env 1", false, "1", true},
		{"env true", false, "true", true},
		{"env TRUE", false, "TRUE", true},
		{"env yes", false, "Yes", true},
		{"env on with spaces", false, " on ", true},
		{"env 0", false, "0", false},
		{"env false", false, "false", false},
		{"env no", false, "no", false},
		{"env off", false, "off", false},
		{"env garbage", false, "maybe", false},
		{"flag overrides env off", true, "0", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(noUpgradeCheckEnv, tt.env)
			if got := upgradeCheckDisabled(tt.flag); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNoUpgradeCheckFlagIsRegistered(t *testing.T) {
	flag := rootCmd.PersistentFlags().Lookup("no-upgrade-check")
	if flag == nil {
		t.Fatal("--no-upgrade-check is not registered")
	}
	if flag.DefValue != "false" {
		t.Fatalf("default = %q, want false (the check stays enabled by default)", flag.DefValue)
	}
}
