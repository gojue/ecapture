// SPDX-License-Identifier: Apache-2.0

package kern

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSocketIPv6NetworkKey(t *testing.T) {
	// Compile the same inline helper as the probes. The map compares the entire
	// key, including the unused address slots, byte for byte.
	fixture := `
#include <arpa/inet.h>
#include <linux/types.h>
#include <stdbool.h>
#include <string.h>
#include "bpf/bpf_endian.h"
typedef __u32 u32;
` + readKernelSource(t, "tc_net_id.h") + `

int main(int argc, char **argv) {
    u32 src[4], dst[4];
    if (inet_pton(AF_INET6, argv[1], src) != 1 || inet_pton(AF_INET6, argv[2], dst) != 1) return 2;
    struct net_id_t got = {.protocol = IPPROTO_TCP, .src_port = 43210, .dst_port = 443};
    struct net_id_t want = got;
    if (argc == 5) {
        if (inet_pton(AF_INET, argv[3], &want.src_ip4) != 1 ||
            inet_pton(AF_INET, argv[4], &want.dst_ip4) != 1) return 2;
    } else {
        memcpy(want.src_ip6, src, sizeof(src));
        memcpy(want.dst_ip6, dst, sizeof(dst));
    }
    set_socket_ipv6_addrs(&got, src, dst);
    return memcmp(&got, &want, sizeof(got)) != 0;
}
`
	bin := filepath.Join(t.TempDir(), "tc_net_id")
	cc := exec.Command("cc", "-O2", "-Wall", "-Werror", "-I../../kern", "-x", "c", "-", "-o", bin)
	cc.Stdin = strings.NewReader(fixture)
	if out, err := cc.CombinedOutput(); err != nil {
		t.Fatalf("compile network key fixture: %v\n%s", err, out)
	}

	const src = "::ffff:192.0.2.1"
	const dst = "::ffff:198.51.100.2"
	for name, args := range map[string][]string{
		"both mapped":         {src, dst, "192.0.2.1", "198.51.100.2"},
		"native IPv6":         {"2001:db8::1", "2001:db8::2"},
		"mapped source":       {src, "2001:db8::2"},
		"mapped peer":         {"::1", dst},
		"IPv4 compatible":     {"::192.0.2.1", "::198.51.100.2"},
		"nonzero first word":  {"2001:db8::ffff:192.0.2.1", dst},
		"nonzero second word": {src, "0:0:0:1::ffff:198.51.100.2"},
		"nonzero fifth group": {"::1:ffff:192.0.2.1", dst},
		"near mapped prefix":  {"::fffe:192.0.2.1", dst},
	} {
		t.Run(name, func(t *testing.T) {
			if err := exec.Command(bin, args...).Run(); err != nil {
				t.Fatalf("socket key for %v: %v", args, err)
			}
		})
	}
}
