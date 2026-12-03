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

// Plaintext TCP payload capture: hooks on tcp_sendmsg / tcp_recvmsg emit
// struct tcp_event, laid out exactly like gotls's struct go_tls_event so user space
// prints the same text preamble (internal/probe/tcp/event.go).
//
// Two routes, the same helpers, maps and events; user space attaches one
// (--hook, internal/probe/tcp/hook.go):
// - kprobe: kprobe + kretprobe (*_entry / *_ret), Linux >= 5.5 with BTF. Every
//   entry to the function, by any process, takes a kretprobe return slot from a
//   host-wide pool and a blocked call holds it; past the pool size the return is
//   skipped and the call emits nothing, silently.
// - fexit: fentry + fexit on a BPF trampoline (*_fentry / *_fexit): no return
//   slots, no such limit. Needs bpf_get_func_arg / bpf_get_func_ret (Linux 5.17)
//   and BPF trampolines for the arch (x86-64 >= 5.5, arm64 >= 6.0).
//   Needs CAP_PERFMON (fentry stores a BTF pointer in a map); the privileged debug
//   container has it; with CAP_BPF only, auto falls back to kprobe with the reason.
// Both keep the entry snapshot in the ctx maps: fexit sees the original argument
// values, but by return time the kernel has advanced msg->msg_iter while copying,
// so the user buffers must still be recorded at entry, keyed by pid_tgid.
//
// Segment invariant (differs from gotls, whose writes are single buffers): one
// hooked call emits exactly its return value (ret) bytes as events of at most
// MAX_DATA_SIZE_OPENSSL (16 KiB). Segments are 16 KiB runs WITHIN one iovec of the
// call's msghdr: at an iovec boundary a non-final segment may be shorter than
// 16 KiB (e.g. writev of 20 KiB + 10 KiB gives 16384 / 4096 / 10240). seg_idx
// (Seg:) is contiguous across iovecs, starting at 0 for each call; last_seg
// (Last:1) marks exactly the segment that ends at ret (none when the call was cut
// at TCP_MAX_SEGMENTS / TCP_MAX_IOV). Consumers MUST use Last/Seg, never segment
// size, to find write boundaries.
//
// Send (Type:WRITE): tcp_sendmsg; the events carry the ret bytes the call took
// from the caller's buffers.
// Receive (Type:READ): tcp_recvmsg; the events carry exactly the
// ret bytes the call copied into the caller's buffers, i.e. what the application
// consumed, in order (the same segment invariant applies). Calls with MSG_PEEK
// (the bytes are read again by a later call), MSG_ERRQUEUE (error queue, not
// stream data), MSG_OOB (the urgent byte, outside the stream) or MSG_TRUNC (TCP
// discards the bytes without copying them, so the buffers hold no payload) emit
// nothing.
// prev_ts chains are per socket, process AND direction (dir is in the key), so a
// READ's Prev is the previous READ on that socket.
//
// Filters: --dst / --dst-host match the remote ip:port, i.e. select client-side
// sockets; --local-port matches the local port, i.e. selects server-side sockets
// (the primary inbound filter: a server socket's local port is the listening
// port). With only one of them set it applies to both directions. Both together
// (user space accepts that only with --direction both) mean sends filtered by dst
// and receives by local port.
//
// Not captured (no event, and prev_ts does not advance, so Prev hides the gap):
// payloads moved by the kernel without a user buffer in the msghdr: on send,
// sendfile / splice / MSG_SPLICE_PAGES (kernel-buffer iterators); on receive,
// splice from a socket and every other tcp_read_sock / read_skb user (kTLS,
// sockmap / strparser), TCP_ZEROCOPY_RECEIVE (tcp_mmap) and io_uring zero-copy
// receive. Sockets whose sk_prot->sendmsg / recvmsg is replaced (sockmap, kTLS)
// never enter tcp_sendmsg / tcp_recvmsg.
//
// Verifier rules (amd64 was rejected on 6.12 by breaking the first one; 7.2, the
// local arm64 VM kernel, accepts it, so a local load does not prove it):
// - Read the kprobe ctx (struct pt_regs) only through the UNMODIFIED ctx pointer
//   at a constant offset: PT_REGS_PARMn(ctx) / PT_REGS_RC(ctx), each a load of
//   its own. Never pick a register by a runtime condition or an index
//   (`c ? PT_REGS_PARM5(ctx) : PT_REGS_PARM4(ctx)` compiles to a select on the
//   offset and one load through ctx+offset: "dereference of modified ctx ptr").
//   Load every candidate, barrier_var() each, then select the value.
// - ctx itself is passed on unmodified (bpf_perf_event_output).
// - Tracing programs (fentry/fexit) read their arguments through BPF_PROG
//   (constant-offset ctx loads, checked against the target's BTF prototype) or
//   bpf_get_func_arg / bpf_get_func_ret, never by a computed ctx offset.
#include "ecapture.h"

#define TCP_EVENT_TYPE_SEND 0  // printed as Type:WRITE
#define TCP_EVENT_TYPE_RECV 1  // printed as Type:READ
// iovec segments remembered per call between entry and return.
#define TCP_MAX_IOV 4

// recvmsg flags (include/linux/socket.h; not in vmlinux.h, which has no macros).
#ifndef MSG_OOB
#define MSG_OOB 1
#endif
#ifndef MSG_PEEK
#define MSG_PEEK 2
#endif
#ifndef MSG_TRUNC
#define MSG_TRUNC 0x20
#endif
#ifndef MSG_ERRQUEUE
#define MSG_ERRQUEUE 0x2000
#endif

// Same layout as struct go_tls_event (kern/gotls_kern.c); offsets in comments.
struct tcp_event {
    u64 ts_ns;      // 0
    u32 pid;        // 8
    u32 tid;        // 12
    s32 data_len;   // 16
    u8 event_type;  // 20: TCP_EVENT_TYPE_SEND / TCP_EVENT_TYPE_RECV
    u8 last_seg;    // 21: 1 on the event whose data ends its hooked call
    u8 seg_idx;     // 22: index of this event's segment within its hooked call
    u8 pad;         // 23
    u32 fd;         // 24: low 32 bits of the struct sock pointer
    u8 src_ip[16];  // 28: local address (IPv4 in the first 4 bytes)
    u16 src_port;   // 44: local port, host byte order
    u16 pad2;       // 46
    u8 dst_ip[16];  // 48: remote address
    u16 dst_port;   // 64: remote port, host byte order
    u8 ip_version;  // 66: 4 or 6
    u8 pad3;        // 67
    char comm[TASK_COMM_LEN];  // 68
    u32 pad4;       // 84
    u64 prev_ts;    // 88: ts_ns of the previous call on this socket and direction (0 if unknown)
    char data[MAX_DATA_SIZE_OPENSSL];  // 96
};

// The wire layout is a contract with the Go decoder and with go_tls_event.
_Static_assert(__builtin_offsetof(struct tcp_event, data_len) == 16, "tcp_event.data_len");
_Static_assert(__builtin_offsetof(struct tcp_event, event_type) == 20, "tcp_event.event_type");
_Static_assert(__builtin_offsetof(struct tcp_event, fd) == 24, "tcp_event.fd");
_Static_assert(__builtin_offsetof(struct tcp_event, src_ip) == 28, "tcp_event.src_ip");
_Static_assert(__builtin_offsetof(struct tcp_event, src_port) == 44, "tcp_event.src_port");
_Static_assert(__builtin_offsetof(struct tcp_event, dst_ip) == 48, "tcp_event.dst_ip");
_Static_assert(__builtin_offsetof(struct tcp_event, dst_port) == 64, "tcp_event.dst_port");
_Static_assert(__builtin_offsetof(struct tcp_event, ip_version) == 66, "tcp_event.ip_version");
_Static_assert(__builtin_offsetof(struct tcp_event, comm) == 68, "tcp_event.comm");
_Static_assert(__builtin_offsetof(struct tcp_event, prev_ts) == 88, "tcp_event.prev_ts");
_Static_assert(__builtin_offsetof(struct tcp_event, data) == 96, "tcp_event.data");

/////////////////////////CONSTANTS ////////////////////////////////
// Set by the probe's ConstantEditors (kernel >= 5.2). target_pid, target_uid,
// target_cgroup_id and less52 come from common.h. The defaults capture both
// directions unfiltered, which is what kernels without global variables get.
const volatile u64 dst_filter_enabled = 0;
const volatile u64 local_port_filter_enabled = 0;
const volatile u64 capture_send = 1;
const volatile u64 capture_recv = 1;
// 1 when tcp_recvmsg's flags are its 5th argument: before Linux 5.19 it was
// (sk, msg, len, nonblock, flags, addr_len); since then (sk, msg, len, flags,
// addr_len), the bundled vmlinux.h shape (7.2 has dropped addr_len too: flags is
// still 4th). User space sets it from the kernel's BTF prototype of tcp_recvmsg.
const volatile u64 recv_flags_arg5 = 0;

/////////////////////////BPF MAPS ////////////////////////////////

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 1024);
} events SEC(".maps");

// Optional destination filter (--dst / --dst-host): when dst_filter_enabled, only
// connections whose remote ip:port is a key here are captured. Key layout is
// dstfilter.Key (internal/probe/dstfilter), same as gotls_dst_key.
struct tcp_dst_key {
    u8 ip[16];  // IPv4 in the first 4 bytes, rest zero
    u16 port;   // host byte order
    u16 pad;
};
_Static_assert(sizeof(struct tcp_dst_key) == 20, "tcp_dst_key must match dstfilter.Key");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct tcp_dst_key);
    __type(value, u8);
    __uint(max_entries, 256);
} tcp_dst_filter SEC(".maps");

// Optional local port filter (--local-port): when local_port_filter_enabled, only
// sockets whose local port (host byte order) is a key here are captured.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u16);
    __type(value, u8);
    __uint(max_entries, 64);
} tcp_local_ports SEC(".maps");

// Last hooked call per socket, process and direction, for tcp_event.prev_ts.
struct tcp_io_key {
    u64 sk;
    u32 pid;
    u8 dir;     // TCP_EVENT_TYPE_SEND / TCP_EVENT_TYPE_RECV
    u8 pad[3];  // zeroed: hash keys compare all bytes
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct tcp_io_key);
    __type(value, u64);
    __uint(max_entries, 10240);
} tcp_last_io SEC(".maps");

// Count of payloads that could not be emitted (e.g. perf output failure).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 1);
} tcp_drops SEC(".maps");

// State saved at entry (kprobe or fentry) for the return (kretprobe or fexit):
// the socket and the user buffers of the msghdr's iterator (an iovec array, or
// one ubuf when is_ubuf).
struct tcp_call_ctx {
    u64 sk;
    u64 iov_base[TCP_MAX_IOV];
    u64 iov_len[TCP_MAX_IOV];
    u32 nr;
    u8 is_ubuf;
    u8 pad[3];
};

// LRU, and the entry programs delete the thread's entry on every reject path:
// a return probe that never ran (kretprobe maxactive exhausted, or a program
// detached between entry and return) leaves an entry behind, which must neither
// grow the map nor be consumed by a later call of the same thread that its entry
// program filtered out.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);  // pid_tgid
    __type(value, struct tcp_call_ctx);
    __uint(max_entries, 10240);
} tcp_send_ctx SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);  // pid_tgid
    __type(value, struct tcp_call_ctx);
    __uint(max_entries, 10240);
} tcp_recv_ctx SEC(".maps");

// The event under construction (16 KiB does not fit on the 512-byte BPF stack).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct tcp_event);
    __uint(max_entries, 1);
} tcp_evt_scratch SEC(".maps");

/////////////////////////HELPERS ////////////////////////////////

// Most events one hooked call emits (16 * 16 KiB = 256 KiB; tcp_emit calls
// tcp_emit_seg this many times). A longer call is cut: no event has Last:1.
#define TCP_MAX_SEGMENTS 16

#ifndef NOCORE
// CO-RE flavours of struct iov_iter for older kernels (the bundled vmlinux.h
// has the >= 6.4 shape: u8 iter_type, __iov, ubuf, __ubuf_iovec).
//   < 5.14: "unsigned int type" = iter type | READ/WRITE direction bit
//   < 6.4:  the iovec array is "iov" (renamed "__iov" in 6.4)
struct iov_iter___old {
    unsigned int type;
    const struct iovec *iov;
} __attribute__((preserve_access_index));

#define TCP_ITER_OTHER 0
#define TCP_ITER_UBUF 1
#define TCP_ITER_IOVEC 2

// Classifies msg_iter: a single user buffer (ITER_UBUF, kernel >= 6.0, what
// write(2)/send(2) use there), a user iovec array (ITER_IOVEC: writev/sendmsg,
// and write(2) before 6.0) or anything else (kernel buffers: not captured).
static __always_inline int tcp_iter_kind(struct iov_iter *it) {
    u32 itype;
    if (bpf_core_field_exists(it->iter_type)) {
        itype = BPF_CORE_READ(it, iter_type);
    } else {
        itype = BPF_CORE_READ((struct iov_iter___old *)it, type) & ~1u;
    }
    if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
        itype == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
        return TCP_ITER_UBUF;
    }
    if (bpf_core_enum_value_exists(enum iter_type, ITER_IOVEC)) {
        return itype == bpf_core_enum_value(enum iter_type, ITER_IOVEC) ? TCP_ITER_IOVEC : TCP_ITER_OTHER;
    }
    // Kernel BTF without enum iter_type: ITER_IOVEC was 4 before 5.14, 0 from 5.14
    // (ITER_UBUF, added in 6.0, always comes with the enum in practice).
    if (!bpf_core_field_exists(it->iter_type)) {
        return itype == 4 ? TCP_ITER_IOVEC : TCP_ITER_OTHER;
    }
    return itype == 0 ? TCP_ITER_IOVEC : TCP_ITER_OTHER;
}

// Snapshots the user buffers msg_iter will copy from, starting at its current
// position (iov_offset), into c: up to TCP_MAX_IOV non-empty (base, len) pairs.
static __always_inline bool tcp_snapshot_iter(struct msghdr *msg, struct tcp_call_ctx *c) {
    struct iov_iter *it = __builtin_preserve_access_index(&msg->msg_iter);
    u64 off = BPF_CORE_READ(it, iov_offset);
    u64 count = BPF_CORE_READ(it, count);
    int kind = tcp_iter_kind(it);

    if (kind == TCP_ITER_UBUF) {
        u64 base = (u64)BPF_CORE_READ(it, ubuf);
        if (!base || count == 0) {
            return false;
        }
        c->iov_base[0] = base + off;
        c->iov_len[0] = count;
        c->nr = 1;
        c->is_ubuf = 1;
        return true;
    }
    if (kind != TCP_ITER_IOVEC) {
        return false;
    }

    const struct iovec *iov;
    if (bpf_core_field_exists(it->__iov)) {
        iov = BPF_CORE_READ(it, __iov);
    } else {
        iov = BPF_CORE_READ((struct iov_iter___old *)it, iov);
    }
    u64 nr_segs = BPF_CORE_READ(it, nr_segs);
    if (!iov || nr_segs == 0) {
        return false;
    }

    u32 n = 0;
#pragma unroll
    for (int i = 0; i < TCP_MAX_IOV; i++) {
        if (i >= nr_segs) {
            break;
        }
        // The iovec array itself is kernel memory (copied in by import_iovec).
        struct iovec v = {};
        if (bpf_probe_read_kernel(&v, sizeof(v), &iov[i]) != 0) {
            break;
        }
        u64 base = (u64)v.iov_base;
        u64 len = v.iov_len;
        if (i == 0) {
            // iov_offset: bytes of the first iovec already consumed.
            if (off >= len) {
                len = 0;
            } else {
                base += off;
                len -= off;
            }
        }
        if (len == 0) {
            continue;
        }
        // Constant indices only: n is 0..i here.
        if (n == 0) {
            c->iov_base[0] = base;
            c->iov_len[0] = len;
        } else if (n == 1) {
            c->iov_base[1] = base;
            c->iov_len[1] = len;
        } else if (n == 2) {
            c->iov_base[2] = base;
            c->iov_len[2] = len;
        } else {
            c->iov_base[3] = base;
            c->iov_len[3] = len;
        }
        n++;
    }
    c->nr = n;
    c->is_ubuf = 0;
    return n > 0;
}

// The socket's 4-tuple as user space prints it: local (src) and remote (dst),
// ports in host byte order. A v4-mapped IPv6 pair (::ffff:a.b.c.d, a dual-stack
// socket talking IPv4) is reported as IPv4, the way dstfilter.ParseDst keys it.
struct tcp_tuple {
    u8 saddr[16];
    u8 daddr[16];
    u16 sport;
    u16 dport;
    u8 version;
};

static __always_inline bool tcp_is_v4_mapped(const u8 *a) {
#pragma unroll
    for (int i = 0; i < 10; i++) {
        if (a[i] != 0) {
            return false;
        }
    }
    return a[10] == 0xff && a[11] == 0xff;
}

static __always_inline bool tcp_read_tuple(struct sock *sk, struct tcp_tuple *t) {
    u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    t->sport = BPF_CORE_READ(sk, __sk_common.skc_num);                // host order
    t->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));  // network order
    if (family == AF_INET) {
        u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(t->saddr, &saddr, 4);
        __builtin_memcpy(t->daddr, &daddr, 4);
        t->version = 4;
    } else if (family == AF_INET6) {
        BPF_CORE_READ_INTO(&t->saddr, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&t->daddr, sk, __sk_common.skc_v6_daddr);
        if (tcp_is_v4_mapped(t->saddr) && tcp_is_v4_mapped(t->daddr)) {
            __builtin_memcpy(t->saddr, &t->saddr[12], 4);
            __builtin_memcpy(t->daddr, &t->daddr[12], 4);
            __builtin_memset(&t->saddr[4], 0, 12);
            __builtin_memset(&t->daddr[4], 0, 12);
            t->version = 4;
        } else {
            t->version = 6;
        }
    } else {
        return false;
    }
    return t->sport != 0 && t->dport != 0;
}

// The optional connection filters (each consulted only when its constant is set):
// --dst / --dst-host on the remote ip:port, --local-port on the local port. When
// both are set (--direction both only), sends are filtered by dst and receives
// by local port: one socket never matches both.
static __always_inline bool tcp_conn_allowed(const struct tcp_tuple *t, u8 dir) {
    bool use_dst = dst_filter_enabled;
    bool use_port = local_port_filter_enabled;
    if (use_dst && use_port) {
        if (dir == TCP_EVENT_TYPE_SEND) {
            use_port = false;
        } else {
            use_dst = false;
        }
    }
    if (use_dst) {
        struct tcp_dst_key key = {};
        __builtin_memcpy(key.ip, t->daddr, sizeof(key.ip));
        key.port = t->dport;
        if (!bpf_map_lookup_elem(&tcp_dst_filter, &key)) {
            return false;
        }
    }
    if (use_port) {
        u16 port = t->sport;
        if (!bpf_map_lookup_elem(&tcp_local_ports, &port)) {
            return false;
        }
    }
    return true;
}

static __always_inline void tcp_count_drop(void) {
    u32 zero = 0;
    u64 *n = bpf_map_lookup_elem(&tcp_drops, &zero);
    if (n) {
        __sync_fetch_and_add(n, 1);
    }
}

// Running position of tcp_emit across its segments.
struct tcp_emit_pos {
    u32 idx;   // current iovec
    u32 done;  // bytes of the call covered by earlier segments
    u64 off;   // offset into the current iovec
};

// Emits one segment (seg_no: a compile-time constant, as in gotls's GOTLS_EMIT_SEG)
// of at most MAX_DATA_SIZE_OPENSSL bytes from the current iovec; returns false
// once the call's `total` bytes are covered or its buffers are exhausted. A
// segment never spans two iovecs. last_seg is set on the segment that ends
// exactly at `total`. A failed user read skips the segment (the consumer sees the
// Seg gap); a failed perf output counts in tcp_drops.
static __always_inline bool tcp_emit_seg(void *ctx, struct tcp_event *ev,
                                         const struct tcp_call_ctx *c, u32 total,
                                         struct tcp_emit_pos *pos, u8 seg_no) {
    const u32 max_chunk = MAX_DATA_SIZE_OPENSSL;
    if (pos->done >= total || pos->idx >= c->nr) {
        return false;
    }
    u64 base, len;
    if (pos->idx == 0) {
        base = c->iov_base[0];
        len = c->iov_len[0];
    } else if (pos->idx == 1) {
        base = c->iov_base[1];
        len = c->iov_len[1];
    } else if (pos->idx == 2) {
        base = c->iov_base[2];
        len = c->iov_len[2];
    } else if (pos->idx == 3) {
        base = c->iov_base[3];
        len = c->iov_len[3];
    } else {
        return false;
    }
    if (pos->off >= len) {
        return false;
    }
    u64 n = len - pos->off;
    if (n > total - pos->done) {
        n = total - pos->done;
    }
    if (n > max_chunk) {
        n = max_chunk;
    }
    // Store, then re-read through a volatile load: the verifier then treats the
    // segment length as a fresh bounded value instead of tracking it back to
    // done/off/len, which would keep every segment's paths apart (state explosion
    // past the 1M-instruction limit).
    ev->data_len = (s32)n;
    u32 chunk = (u32)(*(volatile s32 *)&ev->data_len);
    if (chunk == 0 || chunk > max_chunk) {
        return false;
    }
    ev->seg_idx = seg_no;
    ev->last_seg = (pos->done + chunk == total) ? 1 : 0;
    if (bpf_probe_read_user(&ev->data, chunk, (void *)(base + pos->off)) == 0) {
        if (bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev,
                                  __builtin_offsetof(struct tcp_event, data) + chunk) != 0) {
            tcp_count_drop();
        }
    }
    pos->done += chunk;
    pos->off += chunk;
    if (pos->off >= len) {
        pos->idx++;
        pos->off = 0;
    }
    return true;
}

// Emits the first `total` bytes of the snapshotted buffers, in order, in at most
// TCP_MAX_SEGMENTS events numbered by seg_idx (unrolled by hand for the verifier).
static __always_inline void tcp_emit(void *ctx, struct tcp_event *ev,
                                     const struct tcp_call_ctx *c, u32 total) {
    struct tcp_emit_pos pos = {};
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 0)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 1)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 2)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 3)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 4)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 5)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 6)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 7)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 8)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 9)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 10)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 11)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 12)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 13)) return;
    if (!tcp_emit_seg(ctx, ev, c, total, &pos, 14)) return;
    tcp_emit_seg(ctx, ev, c, total, &pos, 15);
}
#endif  // NOCORE

/////////////////////////PROGRAMS ////////////////////////////////

// recvmsg calls that emit nothing (see the header): the bytes are read again
// later (PEEK), are not stream data (ERRQUEUE, OOB) or are not copied (TRUNC).
#define TCP_RECV_SKIP_FLAGS (MSG_PEEK | MSG_ERRQUEUE | MSG_OOB | MSG_TRUNC)

#ifndef NOCORE
// Reject path of an entry program: drop the thread's stale ctx, if any (see the
// ctx maps). Lookup first: it is lockless, while a delete takes the bucket lock
// even for an absent key, and nearly every call on the node is rejected (another
// cgroup) with no entry to delete.
static __always_inline void tcp_ctx_forget(void *ctx_map, u64 *pid_tgid) {
    if (bpf_map_lookup_elem(ctx_map, pid_tgid)) {
        bpf_map_delete_elem(ctx_map, pid_tgid);
    }
}

// Entry, after the program's own checks: filter, then remember the socket and the
// user buffers for the return probe in ctx_map (tcp_send_ctx / tcp_recv_ctx).
// Nothing is copied here: only the bytes the call actually moved (its return
// value) are emitted. Every reject path deletes the thread's ctx (see the maps).
// sk / msg are the hooked function's first two arguments, read by the caller
// (each route reads its own ctx); ctx is that program's context, unused here.
static __always_inline int tcp_call_entry(void *ctx, void *ctx_map, u64 pid_tgid, u8 dir,
                                          struct sock *sk, struct msghdr *msg) {
    u32 pid = pid_tgid >> 32;
    u32 uid = (u32)bpf_get_current_uid_gid();
    if (filter_rejects(pid, uid)) {
        goto reject;
    }

    if (!sk || !msg) {
        goto reject;
    }
    struct tcp_tuple t = {};
    if (!tcp_read_tuple(sk, &t) || !tcp_conn_allowed(&t, dir)) {
        goto reject;
    }

    struct tcp_call_ctx c = {};
    c.sk = (u64)sk;
    if (!tcp_snapshot_iter(msg, &c)) {
        goto reject;
    }
    bpf_map_update_elem(ctx_map, &pid_tgid, &c, BPF_ANY);
    return 0;

reject:
    tcp_ctx_forget(ctx_map, &pid_tgid);
    return 0;
}

// Return: emit exactly the `ret` bytes the call moved (ret <= 0: nothing was
// sent / received, or EOF), as events of type dir. For a receive the snapshotted
// buffers now hold the ret bytes the kernel copied into them, in order. ret is
// the hooked function's int return value, read by the caller; ctx is the
// program's context, passed on unmodified to bpf_perf_event_output.
static __always_inline int tcp_call_return(void *ctx, void *ctx_map, u8 dir, long ret) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct tcp_call_ctx *saved = bpf_map_lookup_elem(ctx_map, &pid_tgid);
    if (!saved) {
        return 0;
    }
    // Copy before the delete: a freed hash element can be reused at once.
    struct tcp_call_ctx c = *saved;
    bpf_map_delete_elem(ctx_map, &pid_tgid);

    if (ret <= 0) {
        return 0;
    }

    struct sock *sk = (struct sock *)c.sk;
    struct tcp_tuple t = {};
    if (!tcp_read_tuple(sk, &t)) {
        return 0;
    }

    u32 zero = 0;
    struct tcp_event *ev = bpf_map_lookup_elem(&tcp_evt_scratch, &zero);
    if (!ev) {
        return 0;
    }
    ev->ts_ns = bpf_ktime_get_ns();
    ev->pid = pid_tgid >> 32;
    ev->tid = (u32)pid_tgid;
    ev->event_type = dir;
    ev->pad = 0;
    ev->fd = (u32)c.sk;
    __builtin_memcpy(ev->src_ip, t.saddr, sizeof(ev->src_ip));
    ev->src_port = t.sport;
    ev->pad2 = 0;
    __builtin_memcpy(ev->dst_ip, t.daddr, sizeof(ev->dst_ip));
    ev->dst_port = t.dport;
    ev->ip_version = t.version;
    ev->pad3 = 0;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    ev->pad4 = 0;

    // prev_ts: this socket's previous call in this direction by this process. The
    // key's pad bytes are hashed too, so it is zero-initialised.
    struct tcp_io_key k = {};
    k.sk = c.sk;
    k.pid = ev->pid;
    k.dir = dir;
    u64 *prev = bpf_map_lookup_elem(&tcp_last_io, &k);
    ev->prev_ts = prev ? *prev : 0;
    u64 now = ev->ts_ns;
    bpf_map_update_elem(&tcp_last_io, &k, &now, BPF_ANY);

    tcp_emit(ctx, ev, &c, (u32)ret);
    return 0;
}
#endif  // NOCORE

// int tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
// A non-blocking socket may take fewer than `size` bytes and the caller retries
// the rest as a new call, hence ret-bytes emission at return.
SEC("kprobe/tcp_sendmsg")
int tcp_sendmsg_entry(struct pt_regs *ctx) {
#ifndef NOCORE
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!capture_send) {
        tcp_ctx_forget(&tcp_send_ctx, &pid_tgid);
        return 0;
    }
    return tcp_call_entry(ctx, &tcp_send_ctx, pid_tgid, TCP_EVENT_TYPE_SEND,
                          (struct sock *)PT_REGS_PARM1(ctx), (struct msghdr *)PT_REGS_PARM2(ctx));
#else
    return 0;
#endif
}

SEC("kretprobe/tcp_sendmsg")
int tcp_sendmsg_ret(struct pt_regs *ctx) {
#ifndef NOCORE
    return tcp_call_return(ctx, &tcp_send_ctx, TCP_EVENT_TYPE_SEND, (int)PT_REGS_RC(ctx));
#else
    return 0;
#endif
}

// int tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len, int flags, int *addr_len)
// (before 5.19: ..., size_t len, int nonblock, int flags, int *addr_len; see
// recv_flags_arg5). At entry msg_iter describes the empty destination buffers;
// the return probe reads the ret bytes the kernel copied into them.
SEC("kprobe/tcp_recvmsg")
int tcp_recvmsg_entry(struct pt_regs *ctx) {
#ifndef NOCORE
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!capture_recv) {
        tcp_ctx_forget(&tcp_recv_ctx, &pid_tgid);
        return 0;
    }
    // Both registers are loaded unconditionally and the VALUE is selected (see the
    // verifier rules in the header): `cond ? PARM5 : PARM4` lets clang select the
    // pt_regs OFFSET and emit one load through ctx+offset, which 6.12 rejects (7.2
    // accepts it). barrier_var() keeps clang from merging the two loads again.
    int flags4 = (int)PT_REGS_PARM4(ctx);
    int flags5 = (int)PT_REGS_PARM5(ctx);
    barrier_var(flags4);
    barrier_var(flags5);
    int flags = recv_flags_arg5 ? flags5 : flags4;
    if (flags & TCP_RECV_SKIP_FLAGS) {
        tcp_ctx_forget(&tcp_recv_ctx, &pid_tgid);
        return 0;
    }
    return tcp_call_entry(ctx, &tcp_recv_ctx, pid_tgid, TCP_EVENT_TYPE_RECV,
                          (struct sock *)PT_REGS_PARM1(ctx), (struct msghdr *)PT_REGS_PARM2(ctx));
#else
    return 0;
#endif
}

SEC("kretprobe/tcp_recvmsg")
int tcp_recvmsg_ret(struct pt_regs *ctx) {
#ifndef NOCORE
    return tcp_call_return(ctx, &tcp_recv_ctx, TCP_EVENT_TYPE_RECV, (int)PT_REGS_RC(ctx));
#else
    return 0;
#endif
}

#ifndef NOCORE
// The fexit route: the same entry/return helpers on a BPF trampoline (see the
// header). The ctx is an array of the hooked function's arguments (and, for
// fexit, its return value after them); BPF_PROG names the leading ones.

SEC("fentry/tcp_sendmsg")
int BPF_PROG(tcp_sendmsg_fentry, struct sock *sk, struct msghdr *msg, size_t size) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!capture_send) {
        tcp_ctx_forget(&tcp_send_ctx, &pid_tgid);
        return 0;
    }
    return tcp_call_entry(ctx, &tcp_send_ctx, pid_tgid, TCP_EVENT_TYPE_SEND, sk, msg);
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(tcp_sendmsg_fexit, struct sock *sk, struct msghdr *msg, size_t size, int ret) {
    return tcp_call_return(ctx, &tcp_send_ctx, TCP_EVENT_TYPE_SEND, ret);
}

// Only the 3-argument prefix shared by every tcp_recvmsg prototype is declared
// (the verifier checks each ctx access against the target's BTF, and a shorter
// declaration is valid); flags is the 4th or 5th argument (recv_flags_arg5), so
// it is read with bpf_get_func_arg by index, not by a computed ctx offset.
SEC("fentry/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_fentry, struct sock *sk, struct msghdr *msg, size_t len) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!capture_recv) {
        tcp_ctx_forget(&tcp_recv_ctx, &pid_tgid);
        return 0;
    }
    u64 flags = 0;
    // Fails only for an index past the prototype, which recv_flags_arg5 (set
    // from the BTF parameter count) rules out; skip the call if it ever does.
    if (bpf_get_func_arg(ctx, recv_flags_arg5 ? 4 : 3, &flags) != 0 ||
        ((int)flags & TCP_RECV_SKIP_FLAGS)) {
        tcp_ctx_forget(&tcp_recv_ctx, &pid_tgid);
        return 0;
    }
    return tcp_call_entry(ctx, &tcp_recv_ctx, pid_tgid, TCP_EVENT_TYPE_RECV, sk, msg);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_fexit, struct sock *sk) {
    // tcp_recvmsg's prototype varies (see tcp_recvmsg_fentry), so the return
    // value's ctx slot does too: the helper finds it. It fails only outside
    // fexit; ret 0 then just drops the thread's ctx.
    u64 ret = 0;
    if (bpf_get_func_ret(ctx, &ret) != 0) {
        ret = 0;
    }
    return tcp_call_return(ctx, &tcp_recv_ctx, TCP_EVENT_TYPE_RECV, (int)ret);
}
#endif  // NOCORE
