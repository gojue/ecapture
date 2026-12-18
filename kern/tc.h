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

// if vmlinux.h not defined
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

#define TC_PACKET_MIN_SIZE 48
#define PROCESS_ARGS_MAX 256
#define SOCKET_ALLOW 1
#define READ_KERN(ptr)                                     \
    ({                                                     \
        typeof(ptr) _val;                                  \
        __builtin_memset((void *)&_val, 0, sizeof(_val));  \
        bpf_probe_read((void *)&_val, sizeof(_val), &ptr); \
        _val;                                              \
    })

// Set for interfaces whose TC data starts directly at the IP header.
const volatile u32 if_is_l3 = 0;

struct skb_data_event_t {
    uint64_t ts;
    u32 pid;
    char comm[TASK_COMM_LEN];
    u32 len;
    u32 ifindex;
    u32 process_endpoint;  // 1: packet source, 2: packet destination; 0: unknown
    u32 args_len;
    u32 args_truncated;
    char args[PROCESS_ARGS_MAX];
};

struct net_id_t {
    u32 protocol;
    u32 src_port;
    u32 src_ip4;
    u32 dst_port;
    u32 dst_ip4;
    u32 src_ip6[4];
    u32 dst_ip6[4];
};

struct net_ctx_t {
    u32 pid;
    u32 uid;
    u64 cgroup_id;
    char comm[TASK_COMM_LEN];
    u32 args_len;
    u32 args_truncated;
    char args[PROCESS_ARGS_MAX];
};

////////////////////// ebpf maps //////////////////////
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 10240);
} skb_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct skb_data_event_t);
    __uint(max_entries, 1);
} skb_data_buffer_heap SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct net_id_t);
    __type(value, struct net_ctx_t);
    __uint(max_entries, 10240);
} network_map SEC(".maps");

////////////////////// General helper functions //////////////////////

static __always_inline void get_proc_cmdline(struct net_ctx_t *net_ctx) {
    if (filter_rejects(net_ctx->pid, net_ctx->uid)) return;
    struct task_struct *task = (void *)bpf_get_current_task();
    struct mm_struct *mm = READ_KERN(task->mm);
    if (!mm) return;
    unsigned long start = READ_KERN(mm->arg_start);
    unsigned long end = READ_KERN(mm->arg_end);
    if (!start || end <= start) return;
    u32 len = end - start > PROCESS_ARGS_MAX ? PROCESS_ARGS_MAX : end - start;
    // bpf_probe_read accepts user addresses on supported kernels before 5.5.
    // Unlike *_str, it preserves embedded NULs and empty arguments.
    if (bpf_probe_read(net_ctx->args, len, (const void *)start) != 0) return;
    if (READ_KERN(mm->arg_start) != start || READ_KERN(mm->arg_end) != end) return;
    net_ctx->args_len = len;
    net_ctx->args_truncated = end - start > PROCESS_ARGS_MAX;
}

static __always_inline struct skb_data_event_t *make_skb_data_event() {
    u32 zero = 0;
    struct skb_data_event_t *event =
        bpf_map_lookup_elem(&skb_data_buffer_heap, &zero);
    if (event == NULL) {
        return NULL;
    }
    return event;
}

static __always_inline bool skb_revalidate_data(struct __sk_buff *skb,
                                                uint8_t **head, uint8_t **tail,
                                                const u32 offset) {
    if (*head + offset > *tail) {
        if (bpf_skb_pull_data(skb, offset) < 0) {
            return false;
        }

        *head = (uint8_t *)(long)skb->data;
        *tail = (uint8_t *)(long)skb->data_end;

        if (*head + offset > *tail) {
            return false;
        }
    }

    return true;
}

// filter_pcap_ebpf_l2 is a stub to inject pcap-filter.
static __noinline bool filter_pcap_ebpf_l2(void *_skb, void *__skb,
                                           void *___skb, void *data,
                                           void* data_end) {
    return data != data_end && _skb == __skb && __skb == ___skb;
}

static __always_inline bool filter_pcap_l2(struct __sk_buff *skb, void *data,
                                           void *data_end) {
    return filter_pcap_ebpf_l2((void *) skb, (void *) skb, (void *) skb, data,
                               data_end);
}

///////////////////// ebpf functions //////////////////////
static __always_inline int capture_packets(struct __sk_buff *skb, bool is_ingress) {
    // packet data
    unsigned char *data_start = (void *)(long)skb->data;
    unsigned char *data_end = (void *)(long)skb->data_end;

    u32 l3_off = 0;
    u16 proto;
    if (if_is_l3) {
        if (data_start + sizeof(struct iphdr) > data_end) return TC_ACT_OK;
        u8 version = data_start[0] >> 4;
        if (version != 4 && version != 6) return TC_ACT_OK;
        proto = version == 4 ? bpf_htons(ETH_P_IP) : bpf_htons(ETH_P_IPV6);
    } else {
        l3_off = sizeof(struct ethhdr);
        if (data_start + l3_off + sizeof(struct iphdr) > data_end) return TC_ACT_OK;
        proto = ((struct ethhdr *)data_start)->h_proto;
    }

    // The injected filter uses the same link type as the capture interface.
    if (less52 != 1) {
        if (!filter_pcap_l2(skb, data_start, data_end))
            return TC_ACT_OK;
    }

    struct net_id_t conn_id = {0};
    struct net_ctx_t *net_ctx = NULL;
    u32 process_endpoint = 1;
    bool tcp_syn = false;
    if (proto == bpf_htons(ETH_P_IPV6)) {
        // IPv6 packet
        uint32_t l4_hdr_off = l3_off + sizeof(struct ipv6hdr);
        if (!skb_revalidate_data(skb, &data_start, &data_end, l4_hdr_off)) {
            return TC_ACT_OK;
        }

        struct ipv6hdr *iph = (struct ipv6hdr *)(data_start + l3_off);
        if (iph->nexthdr != IPPROTO_TCP && iph->nexthdr != IPPROTO_UDP && iph->nexthdr != IPPROTO_ICMPV6) {
            return TC_ACT_OK;
        }

        conn_id.protocol = iph->nexthdr;
        __builtin_memcpy(conn_id.src_ip6, &iph->saddr, sizeof(iph->saddr));
        __builtin_memcpy(conn_id.dst_ip6, &iph->daddr, sizeof(iph->daddr));

        if (!skb_revalidate_data(skb, &data_start, &data_end, l4_hdr_off + 4)) {
            return TC_ACT_OK;
        }
        // udphdr
        // struct udphdr {
        //  __be16	source;
        //  __be16	dest;
        //  __be16	len;
        //  __sum16	check;
        // };
        // udp protocol reuse tcphdr
        struct tcphdr *hdr = (struct tcphdr *)(data_start + l4_hdr_off);
        if ((unsigned char *)hdr + 4 > data_end) goto emit_packet;
        conn_id.src_port = bpf_ntohs(hdr->source);
        conn_id.dst_port = bpf_ntohs(hdr->dest);

        if (conn_id.protocol == IPPROTO_TCP && (unsigned char *)hdr + 14 <= data_end) {
            tcp_syn = ((unsigned char *)hdr)[13] & 0x02;
        }
        // A new TCP handshake must never inherit a previous use of this tuple.
        if (tcp_syn) bpf_map_delete_elem(&network_map, &conn_id);
        net_ctx = bpf_map_lookup_elem(&network_map, &conn_id);
        if (net_ctx == NULL && conn_id.protocol == IPPROTO_TCP) {
            u32 tmp_ip[4];
            __builtin_memcpy(tmp_ip, conn_id.src_ip6, sizeof(conn_id.src_ip6));
            __builtin_memcpy(conn_id.src_ip6, conn_id.dst_ip6, sizeof(conn_id.dst_ip6));
            __builtin_memcpy(conn_id.dst_ip6, tmp_ip, sizeof(tmp_ip));
            u32 tmp_port = conn_id.src_port;
            conn_id.src_port = conn_id.dst_port;
            conn_id.dst_port = tmp_port;
            if (tcp_syn) bpf_map_delete_elem(&network_map, &conn_id);
            process_endpoint = 2;
            net_ctx = bpf_map_lookup_elem(&network_map, &conn_id);
        }
    } else if (proto == bpf_htons(ETH_P_IP)) {
        // IPv4 packet
        uint32_t l4_hdr_off = l3_off + sizeof(struct iphdr);
        if (!skb_revalidate_data(skb, &data_start, &data_end, l4_hdr_off)) {
            return TC_ACT_OK;
        }
        // IP headers
        struct iphdr *iph = (struct iphdr *)(data_start + l3_off);
        // filter out non-TCP packets
        if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP && iph->protocol != IPPROTO_ICMP) {
            return TC_ACT_OK;
        }

        l4_hdr_off = l3_off + iph->ihl * 4;
        if (iph->ihl < 5 || (bpf_ntohs(iph->frag_off) & 0x3fff)) goto emit_packet;
        conn_id.protocol = iph->protocol;
        conn_id.src_ip4 = iph->saddr;
        conn_id.dst_ip4 = iph->daddr;
        if (!skb_revalidate_data(skb, &data_start, &data_end, l4_hdr_off + 4)) {
            return TC_ACT_OK;
        }
        // debug_bpf_printk("!!!capture_packets src_ip4 : %d, dst_ip4 port :%d\n", conn_id.src_ip4, conn_id.dst_ip4);
        // udp protocol reuse tcphdr
        struct tcphdr *hdr = (struct tcphdr *)(data_start + l4_hdr_off);
        if ((unsigned char *)hdr + 4 > data_end) goto emit_packet;
        conn_id.src_port = bpf_ntohs(hdr->source);
        conn_id.dst_port = bpf_ntohs(hdr->dest);
        // debug_bpf_printk("!!!capture_packets port : %d, dest port :%d\n", conn_id.src_port, conn_id.dst_port);
        if (conn_id.protocol == IPPROTO_TCP && (unsigned char *)hdr + 14 <= data_end) {
            tcp_syn = ((unsigned char *)hdr)[13] & 0x02;
        }
        // A new TCP handshake must never inherit a previous use of this tuple.
        if (tcp_syn) bpf_map_delete_elem(&network_map, &conn_id);
        net_ctx = bpf_map_lookup_elem(&network_map, &conn_id);
        if (net_ctx == NULL && conn_id.protocol == IPPROTO_TCP) {
            // exchange src and dst
            u32 tmp_ip = conn_id.src_ip4;
            conn_id.src_ip4 = conn_id.dst_ip4;
            conn_id.dst_ip4 = tmp_ip;
            u32 tmp_port = conn_id.src_port;
            conn_id.src_port = conn_id.dst_port;
            conn_id.dst_port = tmp_port;
            if (tcp_syn) bpf_map_delete_elem(&network_map, &conn_id);
            process_endpoint = 2;
            net_ctx = bpf_map_lookup_elem(&network_map, &conn_id);
        }
    }

emit_packet:;
    // new packet event
    struct skb_data_event_t *event = make_skb_data_event();
    if (!event) return TC_ACT_OK;
    __builtin_memset(event, 0, sizeof(*event));

    if (net_ctx != NULL) {
        // pid/uid filter (safe to call from TC context)
        if (filter_rejects_base(net_ctx->pid, net_ctx->uid)) {
            return TC_ACT_OK;
        }
        // cgroup filter: use the cgroup_id recorded at sendmsg time (kprobe
        // context) rather than bpf_get_current_cgroup_id() here, which would
        // return the cgroup of whichever process happens to be running on this
        // CPU at TC ingress/egress time and is therefore unreliable.
        if (target_cgroup_id != 0 && net_ctx->cgroup_id != target_cgroup_id) {
            return TC_ACT_OK;
        }

        event->process_endpoint = process_endpoint;
        event->pid = net_ctx->pid;
        __builtin_memcpy(event->comm, net_ctx->comm, TASK_COMM_LEN);
        // Omit optional argv on large SKBs to leave room in the perf sample.
        if (net_ctx->args_len <= PROCESS_ARGS_MAX && skb->len <= 65000) {
            event->args_len = net_ctx->args_len;
            event->args_truncated = net_ctx->args_truncated;
            __builtin_memcpy(event->args, net_ctx->args, PROCESS_ARGS_MAX);
        }
        debug_bpf_printk("capture packet process found, pid: %d, comm :%s\n", event->pid, event->comm);
    }

    event->ts = bpf_ktime_get_ns();
    event->len = skb->len;
    event->ifindex = skb->ifindex;

    u64 flags = BPF_F_CURRENT_CPU;
    flags |= (u64)skb->len << 32;

    // via aquasecurity/tracee    tracee.bpf.c tc_probe
    // if net_packet event not chosen, send minimal data only:
    //     timestamp (u64)      8 bytes
    //     pid (u32)            4 bytes
    //     comm (char[])       16 bytes
    //     packet len (u32)     4 bytes
    //     ifindex (u32)        4 bytes
    //     process endpoint    4 bytes
    //     argv byte length    4 bytes
    //     argv truncated      4 bytes, then argv bytes (maximum 256)
    u32 args_len = event->args_len;
    if (args_len > PROCESS_ARGS_MAX) args_len = 0;
    event->args_len = args_len;
    size_t pkt_size = TC_PACKET_MIN_SIZE + args_len;
    bpf_perf_event_output(skb, &skb_events, flags, event, pkt_size);

    //    debug_bpf_printk("new packet captured on egress/ingress (TC),
    //    length:%d\n", data_len);
    return TC_ACT_OK;
}

// egress_cls_func is called for packets that are going out of the network
SEC("classifier")
int egress_cls_func(struct __sk_buff *skb) {
    return capture_packets(skb, false);
};

// ingress_cls_func is called for packets that are coming into the network
SEC("classifier")
int ingress_cls_func(struct __sk_buff *skb) {
    return capture_packets(skb, true);
};

// Shared helper for tcp_sendmsg / udp_sendmsg kprobes.
// Extracts the 5-tuple from the socket and stores the PID/UID context in
// network_map so that TC classifier can correlate packets to processes.
static __always_inline int trace_sendmsg(struct pt_regs *ctx, u32 protocol) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 current_uid_gid = bpf_get_current_uid_gid();
    u32 uid = current_uid_gid;
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (sk == NULL) {
        return 0;
    }

    u16 family, lport, dport;
    struct net_id_t conn_id = {0};
    bpf_probe_read(&family, sizeof(family), &sk->__sk_common.skc_family);

    if (family == AF_INET6) {
        u32 src_ip6[4], dst_ip6[4];
        bpf_probe_read(&lport, sizeof(lport), &sk->__sk_common.skc_num);
        bpf_probe_read(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
        bpf_probe_read(&src_ip6, sizeof(src_ip6), &sk->__sk_common.skc_v6_rcv_saddr);
        bpf_probe_read(&dst_ip6, sizeof(dst_ip6), &sk->__sk_common.skc_v6_daddr);

        conn_id.protocol = protocol;
        conn_id.src_port = lport;
        conn_id.dst_port = bpf_ntohs(dport);
        __builtin_memcpy(conn_id.src_ip6, src_ip6, sizeof(src_ip6));
        __builtin_memcpy(conn_id.dst_ip6, dst_ip6, sizeof(dst_ip6));
    } else if (family == AF_INET) {
        u32 src_ip4, dst_ip4;
        bpf_probe_read(&lport, sizeof(lport), &sk->__sk_common.skc_num);
        bpf_probe_read(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
        bpf_probe_read(&src_ip4, sizeof(src_ip4), &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read(&dst_ip4, sizeof(dst_ip4), &sk->__sk_common.skc_daddr);

        conn_id.protocol = protocol;
        conn_id.src_port = lport;
        conn_id.src_ip4 = src_ip4;
        conn_id.dst_port = bpf_ntohs(dport);
        conn_id.dst_ip4 = dst_ip4;
    }

    if (conn_id.src_port == 0 || conn_id.dst_port == 0) return 0;

    struct net_ctx_t net_ctx = {0};
    net_ctx.pid = pid;
    net_ctx.uid = uid;
    net_ctx.cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&net_ctx.comm, sizeof(net_ctx.comm));
    if (protocol == IPPROTO_TCP) get_proc_cmdline(&net_ctx);

    debug_bpf_printk("trace_sendmsg pid: %d, comm: %s\n", net_ctx.pid, net_ctx.comm);
    bpf_map_update_elem(&network_map, &conn_id, &net_ctx, BPF_ANY);
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int tcp_sendmsg(struct pt_regs *ctx) {
    return trace_sendmsg(ctx, IPPROTO_TCP);
};

SEC("kprobe/udp_sendmsg")
int udp_sendmsg(struct pt_regs *ctx) { return trace_sendmsg(ctx, IPPROTO_UDP); };

// UDP sendto/QUIC sockets need the resolved per-datagram flow, including the
// selected local address. These functions run inside sendmsg, before TC.
static __always_inline int record_udp_flow(struct net_id_t *id) {
    if (!id->src_port || !id->dst_port) return 0;
    struct net_ctx_t value = {0};
    value.pid = bpf_get_current_pid_tgid() >> 32;
    value.uid = bpf_get_current_uid_gid();
    value.cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(value.comm, sizeof(value.comm));
    get_proc_cmdline(&value);
    bpf_map_update_elem(&network_map, id, &value, BPF_ANY);
    return 0;
}

SEC("kprobe/udp_send_skb")
int trace_udp_send_skb(struct pt_regs *ctx) {
    struct flowi4 *flow = (void *)PT_REGS_PARM2(ctx);
    if (!flow) return 0;
    struct net_id_t id = {.protocol = IPPROTO_UDP};
    id.src_ip4 = READ_KERN(flow->saddr);
    id.dst_ip4 = READ_KERN(flow->daddr);
    id.src_port = bpf_ntohs(READ_KERN(flow->uli.ports.sport));
    id.dst_port = bpf_ntohs(READ_KERN(flow->uli.ports.dport));
    return record_udp_flow(&id);
}

SEC("kprobe/udp_v6_send_skb")
int trace_udp_v6_send_skb(struct pt_regs *ctx) {
    struct flowi6 *flow = (void *)PT_REGS_PARM2(ctx);
    if (!flow) return 0;
    struct net_id_t id = {.protocol = IPPROTO_UDP};
    bpf_probe_read(id.src_ip6, sizeof(id.src_ip6), &flow->saddr);
    bpf_probe_read(id.dst_ip6, sizeof(id.dst_ip6), &flow->daddr);
    id.src_port = bpf_ntohs(READ_KERN(flow->uli.ports.sport));
    id.dst_port = bpf_ntohs(READ_KERN(flow->uli.ports.dport));
    return record_udp_flow(&id);
}
