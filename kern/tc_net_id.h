// SPDX-License-Identifier: Apache-2.0

#ifndef ECAPTURE_TC_NET_ID_H
#define ECAPTURE_TC_NET_ID_H

struct net_id_t {
    u32 protocol;
    u32 src_port;
    u32 src_ip4;
    u32 dst_port;
    u32 dst_ip4;
    u32 src_ip6[4];
    u32 dst_ip6[4];
};

static __always_inline bool is_ipv4_mapped(const u32 addr[4]) {
    return addr[0] == 0 && addr[1] == 0 && addr[2] == bpf_htonl(0x0000ffff);
}

// TC sees IPv4 packets for dual-stack sockets with two mapped endpoints.
// Fill only the wire address family in the zero-initialized key, in network order.
static __always_inline void set_socket_ipv6_addrs(struct net_id_t *id, const u32 src[4], const u32 dst[4]) {
    if (is_ipv4_mapped(src) && is_ipv4_mapped(dst)) {
        id->src_ip4 = src[3];
        id->dst_ip4 = dst[3];
    } else {
        __builtin_memcpy(id->src_ip6, src, sizeof(id->src_ip6));
        __builtin_memcpy(id->dst_ip6, dst, sizeof(id->dst_ip6));
    }
}

#endif
