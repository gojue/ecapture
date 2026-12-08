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

package cmd

import "testing"

func TestBinaryAliasSharesServerPath(t *testing.T) {
	cases := []struct {
		name string
		args []string
		path *string
		set  func(args []string) error
	}{
		{"mysqld", []string{"--binary=/opt/srv", "--mysqld=/opt/srv", "-m=/opt/srv"}, &mysqlConfig.MysqlPath,
			func(a []string) error { return mysqldCmd.PersistentFlags().Parse(a) }},
		{"postgres", []string{"--binary=/opt/srv", "--postgres=/opt/srv", "-m=/opt/srv"}, &postgresConfig.PostgresPath,
			func(a []string) error { return postgresCmd.PersistentFlags().Parse(a) }},
	}
	for _, tc := range cases {
		for _, arg := range tc.args {
			*tc.path = ""
			if err := tc.set([]string{arg}); err != nil {
				t.Fatalf("%s %s: %v", tc.name, arg, err)
			}
			if *tc.path != "/opt/srv" {
				t.Errorf("%s %s: path = %q, want /opt/srv", tc.name, arg, *tc.path)
			}
		}
	}
}
