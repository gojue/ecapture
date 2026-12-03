// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"
	"time"

	"github.com/spf13/cobra"

	gotlsProbe "github.com/gojue/ecapture/v2/internal/probe/gotls"
)

// TestDstResolveIntervalFlag checks that gotlsCmd wires --dst-resolve-interval with
// a 60s default, and that Config.DstResolveInterval ends up 0 when given "0" (meaning
// "resolve once, never again") and otherwise reflects the parsed duration. It binds a
// throwaway command to a throwaway Config, as TestTLSModuleTextSourceFlags does,
// because other tests in this package swap the package-level gotlsConfig for a new
// Config without restoring it, which would leave gotlsCmd's own flags bound to an
// abandoned struct.
func TestDstResolveIntervalFlag(t *testing.T) {
	defaultValue := gotlsCmd.PersistentFlags().Lookup("dst-resolve-interval").DefValue
	if defaultValue != "1m0s" {
		t.Fatalf("default dst-resolve-interval = %q, want 1m0s", defaultValue)
	}

	for _, test := range []struct {
		name string
		args []string
		want time.Duration
	}{
		{name: "default", want: 60 * time.Second},
		{name: "zero means resolve once", args: []string{"--dst-resolve-interval=0"}, want: 0},
		{name: "explicit interval", args: []string{"--dst-resolve-interval=90s"}, want: 90 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := gotlsProbe.NewConfig()
			cmd := &cobra.Command{Use: "gotls"}
			cmd.Flags().DurationVar(&cfg.DstResolveInterval, "dst-resolve-interval", 60*time.Second, "")
			if err := cmd.ParseFlags(test.args); err != nil {
				t.Fatal(err)
			}
			if cfg.DstResolveInterval != test.want {
				t.Fatalf("DstResolveInterval = %s, want %s", cfg.DstResolveInterval, test.want)
			}
		})
	}
}
