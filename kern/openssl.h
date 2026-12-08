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

#include "ecapture.h"
#include "openssl_untag.h"
#include "tc.h"

/***********************************************************
 * Internal structs and definitions
 ***********************************************************/

enum ssl_data_event_type { kSSLRead, kSSLWrite };

#define INVALID_FD 0
#define DEFAULT_BIO_TYPE 0

// ssl_st.type values of OpenSSL >= 3.2 (ssl/ssl_local.h). SSL_read, SSL_write
// and the handshake entry points also accept QUIC connection and stream
// objects, whose layout after the common ssl_st header is not SSL_CONNECTION,
// so SSL_CONNECTION_ST_* offsets must not be applied to them.
#define SSL_TYPE_SSL_CONNECTION 0
#define SSL_TYPE_QUIC_CONNECTION 1
#define SSL_TYPE_QUIC_XSO 2

// openssl_ssl_type returns ssl_st.type. Assets for OpenSSL < 3.2 define no
// SSL_ST_TYPE: every object is a TLS connection. If the field cannot be read
// the object is treated as TLS, which matches the behaviour before the type
// checks existed.
static __always_inline int openssl_ssl_type(void *ssl) {
#ifdef SSL_ST_TYPE
    int type = SSL_TYPE_SSL_CONNECTION;
    if (openssl_probe_read_user(&type, sizeof(type), (void *)((uintptr_t)ssl + SSL_ST_TYPE)) != 0) {
        return SSL_TYPE_SSL_CONNECTION;
    }
    return type;
#else
    return SSL_TYPE_SSL_CONNECTION;
#endif
}

// openssl_resolve_tls_connection maps any SSL object to the SSL_CONNECTION
// that holds its TLS state: the object itself for TLS, qc->tls for a QUIC
// connection (QUIC_CONN_ST_TLS) and xso->conn->tls for a QUIC stream
// (QUIC_XSO_ST_CONN). It returns NULL when the asset lacks the offsets for
// the object's type or a pointer on the way cannot be read.
static __always_inline void *openssl_resolve_tls_connection(void *ssl) {
    int type = openssl_ssl_type(ssl);
    if (type == SSL_TYPE_SSL_CONNECTION) {
        return ssl;
    }
#ifdef QUIC_XSO_ST_CONN
    if (type == SSL_TYPE_QUIC_XSO) {
        void *conn = NULL;
        if (openssl_probe_read_user(&conn, sizeof(conn), (void *)((uintptr_t)ssl + QUIC_XSO_ST_CONN)) != 0 ||
            conn == NULL) {
            return NULL;
        }
        ssl = conn;
        type = openssl_ssl_type(ssl);
    }
#endif
#ifdef QUIC_CONN_ST_TLS
    if (type == SSL_TYPE_QUIC_CONNECTION) {
        void *tls = NULL;
        if (openssl_probe_read_user(&tls, sizeof(tls), (void *)((uintptr_t)ssl + QUIC_CONN_ST_TLS)) != 0 ||
            tls == NULL) {
            return NULL;
        }
        if (openssl_ssl_type(tls) != SSL_TYPE_SSL_CONNECTION) {
            return NULL;
        }
        return tls;
    }
#endif
    return NULL;
}

struct ssl_data_event_t {
    enum ssl_data_event_type type;
    u64 timestamp_ns;
    u32 pid;
    u32 tid;
    char data[MAX_DATA_SIZE_OPENSSL];
    s32 data_len;
    char comm[TASK_COMM_LEN];
    u32 fd;
    s32 version;
    u32 bio_type;
};

struct connect_event_t {
    unsigned __int128 saddr;
    unsigned __int128 daddr;
    char comm[TASK_COMM_LEN];
    u64 timestamp_ns;
    u64 sock;
    u32 pid;
    u32 tid;
    u32 fd;
    u16 family;
    u16 sport;
    u16 dport;
    u8 is_destroy;
    u8 pad[7];
} __attribute__((packed)); // NOTE: do not leave padding hole in this struct.

struct active_ssl_buf {
    /*
     * protocol version (one of SSL2_VERSION, SSL3_VERSION, TLS1_VERSION,
     * DTLS1_VERSION)
     * from ssl/ssl_local.h struct ssl_st
     */
    s32 version;
    u32 fd;
    u32 bio_type;
    const char* buf;
};

struct tcp_fd_info {
    u64 sock;
    int fd;
};

/***********************************************************
 * BPF MAPS
 ***********************************************************/


struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 1024);
} tls_events SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 1024);
} connect_events SEC(".maps");


// Key is thread ID (from bpf_get_current_pid_tgid).
// Value is a pointer to the data buffer argument to SSL_write/SSL_read.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);
    __type(value, struct active_ssl_buf);
    __uint(max_entries, 1024);
} active_ssl_read_args_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);
    __type(value, struct active_ssl_buf);
    __uint(max_entries, 1024);
} active_ssl_write_args_map SEC(".maps");

// BPF programs are limited to a 512-byte stack. We store this value per CPU
// and use it as a heap allocated value.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, struct ssl_data_event_t);
    __uint(max_entries, 1);
} data_buffer_heap SEC(".maps");

// store ssl fd array for SSL_set_fd function hook.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);
    __type(value, u64);
    __uint(max_entries, 10240);
} ssl_st_fd SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);
    __type(value, struct tcp_fd_info);
    __uint(max_entries, 10240);
} tcp_fd_infos SEC(".maps");


/***********************************************************
 * General helper functions
 ***********************************************************/

static __always_inline struct ssl_data_event_t* create_ssl_data_event(
    u64 current_pid_tgid) {
    u32 zero = 0;
    struct ssl_data_event_t* event =
        bpf_map_lookup_elem(&data_buffer_heap, &zero);
    if (event == NULL) {
        return NULL;
    }

    event->timestamp_ns = bpf_ktime_get_ns();
    event->pid = current_pid_tgid >> 32;
    event->tid = current_pid_tgid & 0xffffffff;
    event->fd = INVALID_FD;
    event->bio_type = DEFAULT_BIO_TYPE;

    return event;
}

/***********************************************************
 * BPF syscall processing functions
 ***********************************************************/

static int process_SSL_data(struct pt_regs* ctx, u64 id,
                            enum ssl_data_event_type type, const char* buf,
                            u32 fd, s32 version, u32 bio_type) {
    int len = (int)PT_REGS_RC(ctx);
    if (len < 0) {
        return 0;
    }

    struct ssl_data_event_t* event = create_ssl_data_event(id);
    if (event == NULL) {
        return 0;
    }

    event->type = type;
    event->fd = fd;
    event->bio_type = bio_type;
    event->version = version;
    // This is a max function, but it is written in such a way to keep older BPF
    // verifiers happy.
    event->data_len =
        (len < MAX_DATA_SIZE_OPENSSL ? (len & (MAX_DATA_SIZE_OPENSSL - 1))
                                     : MAX_DATA_SIZE_OPENSSL);
    int ret = openssl_probe_read_user(event->data, event->data_len, buf);
    if (ret) {
        debug_bpf_printk("(OPENSSL) bpf_probe_read_user payload failed, ret: %d\n", ret);
        return 0;
    }
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    bpf_perf_event_output(ctx, &tls_events, BPF_F_CURRENT_CPU, event,
                          sizeof(struct ssl_data_event_t));
    return 0;
}

static u32 process_BIO_type(u64 ssl_bio_addr) {
    u64 *ssl_bio_method_ptr, *ssl_bio_method_type_ptr;
    u64 ssl_bio_method_addr;
    u32 bio_type;
    int ret;

    // get ssl->bio->method
    ssl_bio_method_ptr = (u64 *)(ssl_bio_addr + BIO_ST_METHOD);
    ret = openssl_probe_read_user(&ssl_bio_method_addr, sizeof(ssl_bio_method_addr),
                              ssl_bio_method_ptr);
    if (ret) {
        debug_bpf_printk(
            "(OPENSSL) process_BIO_type: bpf_probe_read ssl_bio_method_ptr failed, ret: %d\n",
            ret);
        return DEFAULT_BIO_TYPE;
    }

    // get ssl->bio->method->type
    ssl_bio_method_type_ptr = (u64 *)(ssl_bio_method_addr + BIO_METHOD_ST_TYPE);
    ret = openssl_probe_read_user(&bio_type, sizeof(bio_type),
                              ssl_bio_method_type_ptr);
    if (ret) {
        debug_bpf_printk(
            "(OPENSSL) process_BIO_type: bpf_probe_read ssl_bio_method_type_ptr failed, ret: %d\n",
            ret);
        return DEFAULT_BIO_TYPE;
    }

    debug_bpf_printk("openssl process_BIO_type bio_type: %d\n", bio_type);
    return bio_type;
}

static int process_SSL_bio(void *ssl, int bio_offset, u32 *fd, u32 *bio_type) {
    u64 *ssl_bio_ptr;
    u64 ssl_bio_addr;
    u64 *ssl_bio_num_ptr;
    u64 ssl_bio_num_addr;
    int ret;

    //  In BoringSSL, the ssl_st->s3->hs object is mainly used; ssl_st->version may be null
    ssl_bio_ptr = (u64 *)(ssl + bio_offset);
    ret = openssl_probe_read_user(&ssl_bio_addr, sizeof(ssl_bio_addr),
                              ssl_bio_ptr);
    if (ret) {
        debug_bpf_printk(
            "(OPENSSL) bpf_probe_read ssl_bio_ptr failed, ret: %d\n",
            ret);
        return ret;
    }

    // get ssl->bio->method->type
    *bio_type = process_BIO_type(ssl_bio_addr);

    // get fd ssl->bio->num
    ssl_bio_num_ptr = (u64 *)(ssl_bio_addr + BIO_ST_NUM);
    ret = openssl_probe_read_user(&ssl_bio_num_addr, sizeof(ssl_bio_num_addr),
                              ssl_bio_num_ptr);
    if (ret) {
        debug_bpf_printk(
            "(OPENSSL) bpf_probe_read ssl_bio_num_ptr failed, ret: %d\n",
            ret);
        return ret;
    }

    *fd = (u32)ssl_bio_num_addr;
    if (*fd == 0) {
        u64 ssl_addr = (u64)ssl;
        u64 *fd_ptr = bpf_map_lookup_elem(&ssl_st_fd, &ssl_addr);
        if (fd_ptr) {
            *fd = (u32)*fd_ptr;
        }
    }
    return 0;
}

static __always_inline int probe_entry_SSL(struct pt_regs* ctx, void *map, int bio_offset) {
    if (!passes_filter(ctx)) {
        return 0;
    }

    void *ssl = openssl_untag_user_pointer((const void *)PT_REGS_PARM1(ctx));
    u64 *ssl_ver_ptr;
    u64 ssl_version = 0;
    int ret;
    // QUIC objects (OpenSSL >= 3.2) carry the stream plaintext in buf, but
    // their SSL_CONNECTION fields live behind qc->tls. Read the version from
    // that inner connection when the asset can reach it, keep fd at zero (the
    // QUIC network BIO is not covered by the offsets) and never apply
    // SSL_CONNECTION_ST_* offsets to the QUIC object itself.
    void *tls = openssl_resolve_tls_connection(ssl);
    int is_tls = (tls == ssl);

#ifndef SSL_SESSION_ST_SSL_VERSION
    if (tls != NULL) {
        ssl_ver_ptr = (u64 *)((uintptr_t)tls + SSL_ST_VERSION);
        ret = openssl_probe_read_user(&ssl_version, sizeof(ssl_version), (void *)ssl_ver_ptr);
        if (ret) {
            debug_bpf_printk("(OPENSSL) bpf_probe_read ssl_ver_ptr failed, ret: %d\n", ret);
        }
    }
#endif

    u32 fd = 0;
    u32 bio_type = 0;
    if (is_tls) {
        ret = process_SSL_bio(ssl, bio_offset, &fd, &bio_type);
        if (ret == 0) {
            debug_bpf_printk("openssl uprobe/SSL entry fd: %d, version: %d\n", fd, ssl_version);
        }
    } else {
        debug_bpf_printk("openssl uprobe/SSL entry on a QUIC object, metadata skipped\n");
    }

    const char *buf = openssl_untag_user_pointer((const void *)PT_REGS_PARM2(ctx));
    struct active_ssl_buf active_ssl_buf_t;
    __builtin_memset(&active_ssl_buf_t, 0, sizeof(active_ssl_buf_t));
    active_ssl_buf_t.fd = fd;
    active_ssl_buf_t.version = ssl_version;
    active_ssl_buf_t.buf = buf;
    active_ssl_buf_t.bio_type = bio_type;
    u64 current_pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(map, &current_pid_tgid, &active_ssl_buf_t, BPF_ANY);
    return 0;
}

static __always_inline int probe_ret_SSL(struct pt_regs* ctx, void *map, enum ssl_data_event_type type) {
    if (!passes_filter(ctx)) {
        return 0;
    }
    u64 current_pid_tgid = bpf_get_current_pid_tgid();

    struct active_ssl_buf* active_ssl_buf_t = bpf_map_lookup_elem(map, &current_pid_tgid);
    if (active_ssl_buf_t != NULL) {
        const char* buf;
        u32 fd = active_ssl_buf_t->fd;
        u32 bio_type = active_ssl_buf_t->bio_type;
        s32 version = active_ssl_buf_t->version;
        bpf_probe_read(&buf, sizeof(const char*), &active_ssl_buf_t->buf);
        process_SSL_data(ctx, current_pid_tgid, type, buf, fd, version, bio_type);
    }
    bpf_map_delete_elem(map, &current_pid_tgid);
    return 0;
}

/***********************************************************
 * BPF probe function entry-points
 ***********************************************************/

// Function signature being probed:
// int SSL_write(SSL *ssl, const void *buf, int num);
SEC("uprobe/SSL_write")
int probe_entry_SSL_write(struct pt_regs* ctx) {
    return probe_entry_SSL(ctx, &active_ssl_write_args_map, SSL_ST_WBIO);
}

SEC("uretprobe/SSL_write")
int probe_ret_SSL_write(struct pt_regs* ctx) {
    return probe_ret_SSL(ctx, &active_ssl_write_args_map, kSSLWrite);
}

// Function signature being probed:
// int SSL_read(SSL *s, void *buf, int num)
SEC("uprobe/SSL_read")
int probe_entry_SSL_read(struct pt_regs* ctx) {
    return probe_entry_SSL(ctx, &active_ssl_read_args_map, SSL_ST_RBIO);
}

SEC("uretprobe/SSL_read")
int probe_ret_SSL_read(struct pt_regs* ctx) {
    return probe_ret_SSL(ctx, &active_ssl_read_args_map, kSSLRead);
}


static __always_inline struct tcp_fd_info *find_fd_info(struct pt_regs *regs) {
    u64 pid_tgid = bpf_get_current_pid_tgid();

    return bpf_map_lookup_elem(&tcp_fd_infos, &pid_tgid);
}

static __always_inline struct tcp_fd_info *lookup_and_delete_fd_info(struct pt_regs *regs) {
    struct tcp_fd_info *fd_info;
    u64 pid_tgid;

    pid_tgid = bpf_get_current_pid_tgid();
    fd_info = bpf_map_lookup_elem(&tcp_fd_infos, &pid_tgid);
    if (fd_info) {
        bpf_map_delete_elem(&tcp_fd_infos, &pid_tgid);
    }
    return fd_info;
}

// libc : int __connect (int fd, __CONST_SOCKADDR_ARG addr, socklen_t len)
// kernel : int __sys_connect(int fd, struct sockaddr __user *uservaddr, int addrlen)
SEC("kprobe/sys_connect")
int probe_connect(struct pt_regs* ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct tcp_fd_info fd_info = {};

    fd_info.fd = PT_REGS_PARM1(ctx);
    bpf_map_update_elem(&tcp_fd_infos, &pid_tgid, &fd_info, BPF_ANY);
    return 0;
}

SEC("kprobe/inet_stream_connect")
int probe_inet_stream_connect(struct pt_regs* ctx) {
    struct tcp_fd_info *fd_info;

    fd_info = find_fd_info(ctx);
    if (fd_info) {
        fd_info->sock = (u64)(void *) PT_REGS_PARM1(ctx);
    }
    return 0;
}

static __always_inline int kretprobe_connect(struct pt_regs *ctx, int fd, struct sock *sk, const bool active) {
    u64 current_pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = current_pid_tgid >> 32;
    u16 address_family = 0;
    unsigned __int128 saddr;
    unsigned __int128 daddr;
    u32 ports;

    if (!passes_filter(ctx)) {
        return 0;
    }

    bpf_probe_read_kernel(&address_family, sizeof(address_family), &sk->__sk_common.skc_family);
    debug_bpf_printk("@ sockaddr FM :%d\n", address_family);

    if (address_family == AF_INET) {
        u64 addrs;
        bpf_probe_read_kernel(&addrs, sizeof(addrs), &sk->__sk_common.skc_addrpair);
        saddr = (__be32)(addrs >> 32);
        daddr = (__be32)addrs;
    } else if (address_family == AF_INET6) {
        bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
    } else {
        return 0;
    }

    // if the connection hasn't been established yet, the ports or addrs are 0.
    bpf_probe_read_kernel(&ports, sizeof(ports), &sk->__sk_common.skc_portpair);
    if (ports == 0 || saddr == 0 || daddr == 0) {
        return 0;
    }

    struct connect_event_t conn;
    __builtin_memset(&conn, 0, sizeof(conn));
    conn.timestamp_ns = bpf_ktime_get_ns();
    conn.pid = pid;
    conn.tid = current_pid_tgid;
    conn.fd = fd;
    conn.family = address_family;
    if (active) {
        conn.dport = bpf_ntohs((u16)ports);
        conn.sport = ports >> 16;
        conn.saddr = saddr;
        conn.daddr = daddr;
    } else {
        conn.sport = bpf_ntohs((u16)ports);
        conn.dport = ports >> 16;
        conn.saddr = daddr;
        conn.daddr = saddr;
    }
    bpf_get_current_comm(&conn.comm, sizeof(conn.comm));
    conn.sock = (u64)sk;

    bpf_perf_event_output(ctx, &connect_events, BPF_F_CURRENT_CPU, &conn,
                          sizeof(struct connect_event_t));
    return 0;
}

SEC("kretprobe/sys_connect")
int retprobe_connect(struct pt_regs* ctx) {
    struct tcp_fd_info *fd_info;
    struct socket *sock;
    struct sock *sk;

    fd_info = lookup_and_delete_fd_info(ctx);
    if (fd_info) {
        sock = (typeof(sock)) fd_info->sock;
        bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
        if (sk) {
            return kretprobe_connect(ctx, fd_info->fd, sk, true);
        }
    }
    return 0;
}

#ifndef IS_ERR_VALUE
#define MAX_ERRNO	4095
#define IS_ERR_VALUE(x) ((unsigned long)(void *)(x) >= (unsigned long)-MAX_ERRNO)
#endif

SEC("kprobe/inet_accept")
int probe_inet_accept(struct pt_regs* ctx) {
    struct tcp_fd_info *fd_info;

    fd_info = find_fd_info(ctx);
    if (fd_info) {
        fd_info->sock = (u64)(void *) PT_REGS_PARM2(ctx);
    }
    return 0;
}

SEC("kretprobe/__sys_accept4")
int retprobe_accept4(struct pt_regs* ctx) {
    struct tcp_fd_info *fd_info;
    struct socket *sock;
    struct sock *sk;
    int fd;

    fd = PT_REGS_RC(ctx);
    if (fd < 0) {
        return 0;
    }

    fd_info = lookup_and_delete_fd_info(ctx);
    if (fd_info) {
        sock = (typeof(sock))(void *) fd_info->sock;
        bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
        if (sk) {
            return kretprobe_connect(ctx, fd, sk, false);
        }
    }
    return 0;
}

SEC("kprobe/tcp_v4_destroy_sock")
int probe_tcp_v4_destroy_sock(struct pt_regs* ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct connect_event_t conn;

    __builtin_memset(&conn, 0, sizeof(conn));
    conn.sock = (u64)sk;
    conn.is_destroy = 1;

    bpf_perf_event_output(ctx, &connect_events, BPF_F_CURRENT_CPU, &conn,
                          sizeof(struct connect_event_t));

    return BPF_OK;
}


// int SSL_set_fd(SSL *s, int fd)
// int SSL_set_rfd(SSL *s, int fd)
// int SSL_set_wfd(SSL *s, int fd)
SEC("uprobe/SSL_set_fd")
int probe_SSL_set_fd(struct pt_regs* ctx) {

    u64 ssl_addr = (u64)openssl_untag_user_pointer((const void *)PT_REGS_PARM1(ctx));
    u64 fd = (u64)PT_REGS_PARM2(ctx);
    bpf_map_update_elem(&ssl_st_fd, &ssl_addr, &fd, BPF_ANY);
    debug_bpf_printk("SSL_set_fd hook!!, ssl_addr: %d, fd: %d\n", ssl_addr, fd);
    return 0;
}
