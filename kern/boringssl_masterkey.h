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
#include "include/tls_constants.h"

// ARM64 MTE/TBI: strip pointer tag from top byte
#define UNTAG_PTR(p) ((p) & 0x00FFFFFFFFFFFFFF)

// https://wiki.openssl.org/index.php/TLS1.3
// Only BoringSSL >= 1.1.1 supports TLS 1.3

// tls13_state is the internal state for the TLS 1.3 handshake.
// values depend on enum client_hs_state_t

// client_hs_state_t state_done  14
#define TLS_CLIENT_STATE_DONE 14

// tls13_server_hs_state_t state13_done  16
#define TLS_1_3_SERVER_STATE_DONE 16

// tls12_server_hs_state_t state12_done
#define TLS_1_2_SERVER_STATE_DONE 21

struct mastersecret_bssl_t {
    // TLS 1.2 or older
    s32 version;
    u8 client_random[SSL3_RANDOM_SIZE];
    u8 secret_[MASTER_SECRET_MAX_LEN];

    // TLS 1.3
    u32 hash_len;

    // bssl::SSL_HANDSHAKE::early_traffic_secret_ is the real TLS 1.3 0-RTT client traffic
    // secret (BoringSSL logs it as CLIENT_EARLY_TRAFFIC_SECRET), not the HKDF Early Secret.
    // It stays zero unless early data was offered, so it is exported unchanged.
    u8 early_traffic_secret_[EVP_MAX_MD_SIZE];
    u8 client_handshake_secret_[EVP_MAX_MD_SIZE];
    u8 server_handshake_secret_[EVP_MAX_MD_SIZE];

    // SSL_HANDSHAKE_CLIENT_TRAFFIC_SECRET_0_
    u8 client_traffic_secret_0_[EVP_MAX_MD_SIZE];

    u8 server_traffic_secret_0_[EVP_MAX_MD_SIZE];
    u8 exporter_secret[EVP_MAX_MD_SIZE];
};

// Label-based event emitted from BoringSSL's internal ssl_log_secret function.
// The layout intentionally matches handlers.GoTLSMasterSecretEvent consumers.
#define BSSL_KEYLOG_LABEL_SIZE 32
#define BSSL_KEYLOG_VALUE_SIZE 64
struct bssl_keylog_event_t {
    u8 label[BSSL_KEYLOG_LABEL_SIZE];
    u8 label_len;
    u8 client_random[BSSL_KEYLOG_VALUE_SIZE];
    u8 client_random_len;
    u8 secret_[BSSL_KEYLOG_VALUE_SIZE];
    u8 secret_len;
};

// ssl/internal.h line 2653   SSL3_STATE
struct ssl3_state_st {
    u64 read_sequence;
    // Ensure BoringSSL state_st client_random offset is at 48
    u64 write_sequence;
    unsigned char server_random[SSL3_RANDOM_SIZE];
    unsigned char client_random[SSL3_RANDOM_SIZE];
};

/*
 * 最好的办法是先判断当前SSL的模式，是server还是client。 目前ssl->server 字段是bool类型，offsetof方法不太好读取
 * 暂时使用state的最小值代替， 下面 TLS 1.3的判断机制也是这样。
 *
 * The best way is to first determine the current SSL mode, whether it is server or client. Currently,
 * the ssl->server field is of bool type, and using the offsetof method is not very readable.
 * Therefore, the minimum value of the state is temporarily used instead.
 * The judgment mechanism for TLS 1.3 follows the same approach.
 */
// constant of boringssl SSL state
#define CLIENT_STATE13_READ_SERVER_FINISHED 8      // ssl/tls13_client.cc line 51: state_read_server_finished
#define CLIENT_STATE13_DONE 14                     // ssl/tls13_client.cc line 51: state_done
#define SERVER_STATE13_READ_CLIENT_FINISHED 14     // ssl/internal.h line 1786: state13_read_client_finished
#define SERVER_STATE13_SEND_NEW_SESSION_TICKET 15  // ssl/internal.h line 1786: state13_send_new_session_ticket
#define SERVER_STATE13_DONE 16                     // ssl/internal.h line 1786: state13_done

#define CLIENT_STATE12_SEND_CLIENT_FINISHED 16  // ssl/handshake_client.cc line 201: state_send_client_finished
#define CLIENT_STATE12_DONE 22                  // ssl/handshake_client.cc line 201: state_done
#define SERVER_STATE12_READ_CLIENT_FINISHED 18  // ssl/internal.h line 1766: state12_read_client_finished
#define SERVER_STATE12_DONE 21                  // ssl/internal.h line 1766: state12_done

#define BORINGSSL_SSL_MAX_MASTER_KEY_LENGTH 48  // via https://android.googlesource.com/platform/external/boringssl/+/refs/heads/android16-release/src/ssl/internal.h#4467

// Default offsets for TLS 1.3 traffic secrets in SSL3_STATE.
// Kern headers that define these (a_15, a_16) override via their own #define.
#ifndef BSSL__SSL3_STATE_SERVER_TRAFFIC_SECRET_0
#define BSSL__SSL3_STATE_SERVER_TRAFFIC_SECRET_0 0x120
#endif
#ifndef BSSL__SSL3_STATE_CLIENT_TRAFFIC_SECRET_0
#define BSSL__SSL3_STATE_CLIENT_TRAFFIC_SECRET_0 0x150
#endif
#ifndef BSSL__SSL3_STATE_SERVER_TRAFFIC_SECRET_0_LEN
#define BSSL__SSL3_STATE_SERVER_TRAFFIC_SECRET_0_LEN 0x1B0
#endif
#ifndef BSSL__SSL3_STATE_CLIENT_TRAFFIC_SECRET_0_LEN
#define BSSL__SSL3_STATE_CLIENT_TRAFFIC_SECRET_0_LEN 0x1B1
#endif
#ifndef BSSL__SSL3_STATE_ESTABLISHED_SESSION
#define BSSL__SSL3_STATE_ESTABLISHED_SESSION 0x1d0
#endif

struct ssl3_handshake_st {
    // state is the internal state for the TLS 1.2 and below handshake. Its
    // values depend on |do_handshake| but the starting state is always zero.
    s32 state;

    // tls13_state is the internal state for the TLS 1.3 handshake. Its values
    // depend on |do_handshake| but the starting state is always zero.
    s32 tls13_state;
};


/////////////////////////BPF MAPS ////////////////////////////////

// bpf map
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 1024);
} mastersecret_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, struct mastersecret_bssl_t);
    __uint(max_entries, 2048);
} bpf_context SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct mastersecret_bssl_t);
    __uint(max_entries, 1);
} bpf_context_gen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, u64);
    __uint(max_entries, 1024);
} bssl_do_handshake_map SEC(".maps");

/////////////////////////COMMON FUNCTIONS ////////////////////////////////
// Allocate a mastersecret_bssl_t on the BPF "heap" to work around
// the 512-byte stack limit.
static __always_inline struct mastersecret_bssl_t *make_event() {
    u32 key_gen = 0;
    struct mastersecret_bssl_t *bpf_ctx = bpf_map_lookup_elem(&bpf_context_gen, &key_gen);
    if (!bpf_ctx) return 0;
    u64 id = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&bpf_context, &id, bpf_ctx, BPF_ANY);
    return bpf_map_lookup_elem(&bpf_context, &id);
}

// in boringssl, the master secret is stored in src/ssl/handshake.cc  581
// const SSL_SESSION *ssl_handshake_session(const SSL_HANDSHAKE *hs) {
static __always_inline u64 get_session_addr(void *ssl_st_ptr, u64 s3_address, u64 ssl_hs_st_ptr) {
    u64 tmp_address;
    int ret;

    // second: ssl_st->s3->hs->new_session
    u64 *ssl_new_session_st_ptr = (u64 *)(ssl_hs_st_ptr + BSSL__SSL_HANDSHAKE_NEW_SESSION);
    ret = bpf_probe_read_user(&tmp_address, sizeof(tmp_address), ssl_new_session_st_ptr);
    // if ret !=0 or tmp_address == 0 then we try to get the session from
    // ssl_st
    if (ret == 0 && tmp_address != 0) {
        debug_bpf_printk("ssl_st->s3->hs->new_session is not null, address :%llx\n", tmp_address);
        return UNTAG_PTR(tmp_address);
    }

    // third: ssl_st->session
    u64 *ssl_session_st_ptr = (u64 *)(ssl_st_ptr + SSL_ST_SESSION);
    ret = bpf_probe_read_user(&tmp_address, sizeof(tmp_address), ssl_session_st_ptr);
    if (ret) {
        debug_bpf_printk(
            "(OPENSSL) bpf_probe_read ssl_st_ptr:%llx, "
            "ssl_session_st_ptr:%llx  failed, ret :%d\n",
            ssl_st_ptr, ssl_new_session_st_ptr, ret);
        return 0;
    }
    return UNTAG_PTR(tmp_address);
}

/////////////////////////BPF FUNCTIONS ////////////////////////////////
SEC("uprobe/bssl_keylog")
int uprobe_bssl_keylog(struct pt_regs *ctx) {
    if (!passes_filter(ctx)) {
        return 0;
    }

    u64 ssl_st_ptr = UNTAG_PTR((u64)PT_REGS_PARM1(ctx));
    u64 label_ptr = UNTAG_PTR((u64)PT_REGS_PARM2(ctx));
    u64 secret_ptr = UNTAG_PTR((u64)PT_REGS_PARM3(ctx));
    u64 secret_len = (u64)PT_REGS_PARM4(ctx);
    if (ssl_st_ptr == 0 || label_ptr == 0 || secret_ptr == 0 || secret_len == 0 ||
        secret_len > BSSL_KEYLOG_VALUE_SIZE) {
        return 0;
    }

    struct bssl_keylog_event_t event = {};
    int ret = bpf_probe_read_user_str(&event.label, sizeof(event.label), (void *)label_ptr);
    if (ret <= 1 || ret > sizeof(event.label)) {
        return 0;
    }
    event.label_len = ret - 1;

    u64 s3_addr = 0;
    ret = bpf_probe_read_user(&s3_addr, sizeof(s3_addr), (void *)(ssl_st_ptr + SSL_ST_S3));
    if (ret || s3_addr == 0) {
        return 0;
    }
    s3_addr = UNTAG_PTR(s3_addr);

    ret =
        bpf_probe_read_user(&event.client_random, SSL3_RANDOM_SIZE, (void *)(s3_addr + BSSL__SSL3_STATE_CLIENT_RANDOM));
    if (ret) {
        return 0;
    }
    event.client_random_len = SSL3_RANDOM_SIZE;

    ret = bpf_probe_read_user(&event.secret_, secret_len, (void *)secret_ptr);
    if (ret) {
        return 0;
    }
    event.secret_len = secret_len;

    bpf_perf_event_output(ctx, &mastersecret_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    return 0;
}

SEC("uprobe/SSL_write_key")
int probe_ssl_master_key(struct pt_regs *ctx) {
    u64 current_pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = current_pid_tgid >> 32;

    if (!passes_filter(ctx)) {
        return 0;
    }

    // mastersecret_bssl_t sent to userspace
    struct mastersecret_bssl_t *mastersecret = make_event();
    // Get a ssl_st pointer
    void *ssl_st_ptr = (void *)UNTAG_PTR((u64)PT_REGS_PARM1(ctx));
    if (!mastersecret) {
        debug_bpf_printk("mastersecret is null\n");
        return 0;
    }

    u64 address;
    u64 s3_address;
    int ret;
    int ssl_version;
    // Get a ssl_session_st pointer
    u64 *ssl_s3_st_ptr = (u64 *)(ssl_st_ptr + SSL_ST_S3);
    mastersecret->version = 0;
#ifndef SSL_SESSION_ST_SSL_VERSION
    u64 *ssl_version_ptr = (u64 *)(ssl_st_ptr + SSL_ST_VERSION);
    // Get SSL->version pointer
    ret = bpf_probe_read_user(&ssl_version, sizeof(ssl_version), (void *)ssl_version_ptr);
    if (ret) {
        debug_bpf_printk("bpf_probe_read tls_version failed, ret :%d\n", ret);
//        return 0; // In BoringSSL, version may be 0, mainly because the ssl->s3->hs object is used
    }
    mastersecret->version = ssl_version & 0xFFFF;  //  uint16_t version;
#endif

    // Get ssl3_state_st pointer
    ret = bpf_probe_read_user(&address, sizeof(address), ssl_s3_st_ptr);
    if (ret) {
        debug_bpf_printk("bpf_probe_read ssl_s3_st_ptr pointer failed, ret :%d\n", ret);
        return 0;
    }
    address = UNTAG_PTR(address);
    s3_address = address;

#ifdef BSSL__SSL3_STATE_VERSION
    // Android 16: ssl_st.version was removed; the negotiated protocol version
    // now lives in SSL3_STATE.version. Read it here — before the TLS 1.2/1.3
    // branch decision — so that TLS 1.3 connections are correctly identified.
    u64 *s3_version_ptr = (u64 *)(s3_address + BSSL__SSL3_STATE_VERSION);
    ret = bpf_probe_read_user(&ssl_version, sizeof(ssl_version), (void *)s3_version_ptr);
    if (ret == 0) {
        mastersecret->version = ssl_version & 0xFFFF;
        debug_bpf_printk("s3->version: %d\n", mastersecret->version);
    }
#endif

    struct ssl3_state_st ssl3_stat;
    ret = bpf_probe_read_user(&ssl3_stat, sizeof(ssl3_stat), (void *)address);
    if (ret) {
        debug_bpf_printk("bpf_probe_read ssl3_state_st struct failed, ret :%d\n", ret);
        return 0;
    }

    ret = bpf_probe_read_kernel(
        &mastersecret->client_random, sizeof(mastersecret->client_random), (void *)&ssl3_stat.client_random);
    if (ret) {
        debug_bpf_printk("bpf_probe_read_kernel ssl3_stat.client_random failed, ret :%d\n", ret);
        return 0;
    }

    // get s3->hs address first
    u64 ssl_hs_st_addr;
    u64 *ssl_hs_st_ptr = (u64 *)(s3_address + BSSL__SSL3_STATE_HS);
    ret = bpf_probe_read_user(&ssl_hs_st_addr, sizeof(ssl_hs_st_addr), ssl_hs_st_ptr);
    if (ret || ssl_hs_st_addr == 0) {
        //        debug_bpf_printk("bpf_probe_read ssl_hs_st_ptr failed, ret
        //        :%d\n", ret);
        return 0;
    }
    ssl_hs_st_addr = UNTAG_PTR(ssl_hs_st_addr);

    //////////////////// get hash len //////////////////
    u8 hash_len;
    u64 *ssl_hs_hashlen_ptr = (u64 *)(ssl_hs_st_addr + SSL_HANDSHAKE_HASH_LEN_);
    ret = bpf_probe_read_user(&hash_len, sizeof(hash_len), ssl_hs_hashlen_ptr);
    if (ret) {
        debug_bpf_printk("bpf_probe_read ssl_hs_st_ptr failed, ret :%d, hash_len:%d\n", ret, hash_len);
        return 0;
    }
    mastersecret->hash_len = hash_len;

    u16 client_version;
    u64 *ssl_hs_cv_ptr = (u64 *)(ssl_hs_st_addr + BSSL__SSL_HANDSHAKE_CLIENT_VERSION);
    ret = bpf_probe_read_user(&client_version, sizeof(client_version), ssl_hs_cv_ptr);
    if (ret) {
        debug_bpf_printk("bpf_probe_read ssl_hs_st_ptr failed, ret :%d, client_version:%d\n", ret, hash_len);
        return 0;
    }

    struct ssl3_handshake_st ssl3_hs_state;
    u64 *ssl_hs_state_ptr = (u64 *)(ssl_hs_st_addr + BSSL__SSL_HANDSHAKE_STATE);
    ret = bpf_probe_read_user(&ssl3_hs_state, sizeof(ssl3_hs_state), (void *)ssl_hs_state_ptr);
    if (ret) {
        debug_bpf_printk("bpf_probe_read ssl_hs_state_ptr struct failed, ret :%d\n", ret);
        return 0;
    }

    ///////////// debug info  /////////

    debug_bpf_printk("client_version:%d, state:%d, tls13_state:%d\n", client_version, ssl3_hs_state.state,
        ssl3_hs_state.tls13_state);
    debug_bpf_printk("TLS version :%d, hash_len:%d, \n", mastersecret->version, hash_len);
    // Determine current TLS connection state
    // handshake->handshake_finalized = hs_st_addr + BSSL__SSL_HANDSHAKE_HINTS +
    s32 all_bool;
    u64 *hs_ptr_ab = (u64 *)(ssl_hs_st_addr + BSSL__SSL_HANDSHAKE_HINTS + 8);
    ret = bpf_probe_read_user(&all_bool, sizeof(all_bool), hs_ptr_ab);
    if (ret) {
        debug_bpf_printk(
            "bpf_probe_read BSSL__SSL_HANDSHAKE_HINTS failed, ret:%d, ssl_hs_st_ptr:%lx\n", ret, ssl_hs_st_addr);
        return 0;
    }
    debug_bpf_printk("SSL_HANDSHAKE_ALLBOOL:%d, ssl_hs_st_addr:%lx\n", all_bool, ssl_hs_st_addr);

    ///////////////////////// get TLS 1.2 master secret ////////////////////
    if (mastersecret->version != TLS1_3_VERSION) {
        if (ssl3_hs_state.state < CLIENT_STATE12_SEND_CLIENT_FINISHED) {
            // not finished yet.
            return 0;
        }
        // Get ssl_session_st pointer
        u64 ssl_session_st_addr;
        ssl_session_st_addr = get_session_addr(ssl_st_ptr, s3_address, ssl_hs_st_addr);
        if (ssl_session_st_addr == 0) {
            //            debug_bpf_printk("ssl_session_st_addr is null\n");
            return 0;
        }
        debug_bpf_printk("s3_address:%llx, ssl_session_st_addr addr :%llx\n", s3_address, ssl_session_st_addr);

// in Android16, BoringSSL changed SSL_VERSION field to SSL_SESSION_ST_SSL_VERSION, via # https://github.com/gojue/ecapture/issues/842
#ifdef SSL_SESSION_ST_SSL_VERSION
    u64 *ssl_version_ptr = (u64 *)(ssl_session_st_addr + SSL_SESSION_ST_SSL_VERSION);
    ret = bpf_probe_read_user(&ssl_version, sizeof(ssl_version), (void *)ssl_version_ptr);
    if (ret) {
        debug_bpf_printk("bpf_probe_read tls_version failed, ret :%d\n", ret);
    }
    mastersecret->version = ssl_version & 0xFFFF;  //  uint16_t version;
#endif

        if (SSL_SESSION_ST_SECRET_LENGTH == 0xFF) {
            // In Android16, BoringSSL droped SECRET_LENGTH field.
            mastersecret->hash_len = BORINGSSL_SSL_MAX_MASTER_KEY_LENGTH;
        } else {
            s32 secret_length;
            u64 *ms_len_ptr = (u64 *)(ssl_session_st_addr + SSL_SESSION_ST_SECRET_LENGTH);
            ret = bpf_probe_read_user(&secret_length, sizeof(secret_length), ms_len_ptr);
            if (ret) {
                debug_bpf_printk(
                    "bpf_probe_read SSL_SESSION_ST_SECRET_LENGTH failed, ms_len_ptr:%llx, ret :%d\n", ms_len_ptr, ret);
                return 0;
            }
            mastersecret->hash_len = secret_length;
        }
        debug_bpf_printk(" secret_length:%d\n", mastersecret->hash_len);

        u64 *ms_ptr = (u64 *)(ssl_session_st_addr + SSL_SESSION_ST_SECRET);
        ret = bpf_probe_read_user(&mastersecret->secret_, sizeof(mastersecret->secret_), ms_ptr);
        if (ret) {
            debug_bpf_printk("bpf_probe_read SSL_SESSION_ST_SECRET failed, ms_ptr:%llx, ret:%d\n", ms_ptr, ret);
            return 0;
        }

        debug_bpf_printk(
            "master_key: %x %x %x\n", mastersecret->secret_[0], mastersecret->secret_[1], mastersecret->secret_[2]);

        bpf_perf_event_output(
            ctx, &mastersecret_events, BPF_F_CURRENT_CPU, mastersecret, sizeof(struct mastersecret_bssl_t));
        return 0;
    }

    // ssl 1.3  server and client mode.
    if (ssl3_hs_state.tls13_state < CLIENT_STATE13_READ_SERVER_FINISHED) {
        // not finished yet.
        return 0;
    }

    //////////////////// TLS 1.3 master secret ////////////////////////

    void *es_ptr_tls13 = (void *)(ssl_hs_st_addr + SSL_HANDSHAKE_EARLY_TRAFFIC_SECRET_);
    ret = bpf_probe_read_user(
        &mastersecret->early_traffic_secret_, sizeof(mastersecret->early_traffic_secret_), (void *)es_ptr_tls13);
    if (ret) {
        debug_bpf_printk("bpf_probe_read SSL_HANDSHAKE_EARLY_TRAFFIC_SECRET_ failed, ret:%d\n", ret);
        // if ret != 0 , ignore this error.
    }

    void *hs_ptr_tls13 = (void *)(ssl_hs_st_addr + SSL_HANDSHAKE_CLIENT_HANDSHAKE_SECRET_);
    ret = bpf_probe_read_user(
        &mastersecret->client_handshake_secret_, sizeof(mastersecret->client_handshake_secret_), (void *)hs_ptr_tls13);
    if (ret) {
        debug_bpf_printk("bpf_probe_read SSL_HANDSHAKE_CLIENT_HANDSHAKE_SECRET_ failed, ret :%d\n", ret);
        return 0;
    }

    void *hth_ptr_tls13 = (void *)(ssl_hs_st_addr + SSL_HANDSHAKE_SERVER_HANDSHAKE_SECRET_);
    ret = bpf_probe_read_user(
        &mastersecret->server_handshake_secret_, sizeof(mastersecret->server_handshake_secret_), (void *)hth_ptr_tls13);
    if (ret) {
        debug_bpf_printk("bpf_probe_read SSL_HANDSHAKE_SERVER_TRAFFIC_SECRET_0_ failed, ret:%d\n", ret);
        return 0;
    }

    void *cats_ptr_tls13 = (void *)(ssl_hs_st_addr + SSL_HANDSHAKE_CLIENT_TRAFFIC_SECRET_0_);
    ret = bpf_probe_read_user(&mastersecret->client_traffic_secret_0_, sizeof(mastersecret->client_traffic_secret_0_),
        (void *)cats_ptr_tls13);
    if (ret) {
        debug_bpf_printk("bpf_probe_read SSL_HANDSHAKE_CLIENT_TRAFFIC_SECRET_0_ failed, ret:%d\n", ret);
        return 0;
    }

    void *sats_ptr_tls13 = (void *)(ssl_hs_st_addr + SSL_HANDSHAKE_SERVER_TRAFFIC_SECRET_0_);
    ret = bpf_probe_read_user(&mastersecret->server_traffic_secret_0_, sizeof(mastersecret->server_traffic_secret_0_),
        (void *)sats_ptr_tls13);
    if (ret) {
        debug_bpf_printk("bpf_probe_read SSL_HANDSHAKE_SERVER_TRAFFIC_SECRET_0_ failed, ret :%d\n", ret);
        return 0;
    }

    void *ems_ptr_tls13 = (void *)(s3_address + BSSL__SSL3_STATE_EXPORTER_SECRET);
    ret = bpf_probe_read_user(
        &mastersecret->exporter_secret, sizeof(mastersecret->exporter_secret), (void *)ems_ptr_tls13);
    if (ret) {
        debug_bpf_printk("bpf_probe_read SSL_HANDSHAKE_EXPECTED_CLIENT_FINISHED_ failed, ret :%d\n", ret);
        return 0;
    }

    bpf_perf_event_output(
        ctx, &mastersecret_events, BPF_F_CURRENT_CPU, mastersecret, sizeof(struct mastersecret_bssl_t));
    return 0;
}

/////////////////////////SSL_do_handshake PROBES ////////////////////////////////

SEC("uprobe/bssl_do_handshake")
int uprobe_bssl_do_handshake(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_printk("bssl_entry: pid=%d uid=%d", pid, uid);
    if (!passes_filter(ctx)) {
        bpf_printk("bssl_entry: FILTERED pid=%d uid=%d", pid, uid);
        return 0;
    }
    u64 ssl_ptr = UNTAG_PTR((u64)PT_REGS_PARM1(ctx));
    bpf_printk("bssl_entry: ssl_ptr=%llx", ssl_ptr);
    bpf_map_update_elem(&bssl_do_handshake_map, &pid_tgid, &ssl_ptr, BPF_ANY);
    return 0;
}

SEC("uretprobe/bssl_do_handshake")
int uretprobe_bssl_do_handshake(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_printk("bssl_ret: pid_tgid=%llx", pid_tgid);
    if (!passes_filter(ctx)) {
        return 0;
    }

    int ret_val = (int)PT_REGS_RC(ctx);
    bpf_printk("bssl_ret: ret_val=%d", ret_val);
    if (ret_val != 1) {
        return 0;
    }

    u64 *ssl_ptr_p = bpf_map_lookup_elem(&bssl_do_handshake_map, &pid_tgid);
    if (!ssl_ptr_p) {
        bpf_printk("bssl_ret: map miss");
        return 0;
    }
    u64 ssl_st_ptr = *ssl_ptr_p;
    bpf_map_delete_elem(&bssl_do_handshake_map, &pid_tgid);

    struct mastersecret_bssl_t *mastersecret = make_event();
    if (!mastersecret) {
        return 0;
    }

    int ret;
    u64 s3_addr;
    u64 *ssl_s3_ptr = (u64 *)(ssl_st_ptr + SSL_ST_S3);
    ret = bpf_probe_read_user(&s3_addr, sizeof(s3_addr), ssl_s3_ptr);
    if (ret || s3_addr == 0) {
        bpf_printk("bssl_hs: s3 read failed ret=%d s3=%llx", ret, s3_addr);
        return 0;
    }
    s3_addr = UNTAG_PTR(s3_addr);

    struct ssl3_state_st ssl3_stat;
    ret = bpf_probe_read_user(&ssl3_stat, sizeof(ssl3_stat), (void *)s3_addr);
    if (ret) {
        return 0;
    }
    bpf_probe_read_kernel(&mastersecret->client_random,
        sizeof(mastersecret->client_random), (void *)&ssl3_stat.client_random);

    int ssl_version = 0;
#ifndef SSL_SESSION_ST_SSL_VERSION
    bpf_probe_read_user(&ssl_version, sizeof(ssl_version),
        (void *)(ssl_st_ptr + SSL_ST_VERSION));
#else
    bpf_probe_read_user(&ssl_version, sizeof(ssl_version),
        (void *)(s3_addr + BSSL__SSL3_STATE_VERSION));
#endif
    mastersecret->version = ssl_version & 0xFFFF;

    if (mastersecret->version == TLS1_3_VERSION) {
        goto tls13_path;
    }

    // TLS 1.2 path (also entered when version == 0, i.e. unreadable)
    {
        u64 session_addr = 0;
        ret = bpf_probe_read_user(&session_addr, sizeof(session_addr),
            (void *)(s3_addr + BSSL__SSL3_STATE_ESTABLISHED_SESSION));
        if (ret || session_addr == 0) {
            ret = bpf_probe_read_user(&session_addr, sizeof(session_addr),
                (void *)(ssl_st_ptr + SSL_ST_SESSION));
        }
        if (ret || session_addr == 0) {
            // No session found — version might be wrong; try TLS 1.3 path
            if (mastersecret->version == 0) {
                mastersecret->version = TLS1_3_VERSION;
                goto tls13_path;
            }
            return 0;
        }
        session_addr = UNTAG_PTR(session_addr);

#ifdef SSL_SESSION_ST_SSL_VERSION
        u64 *sess_ver_ptr = (u64 *)(session_addr + SSL_SESSION_ST_SSL_VERSION);
        bpf_probe_read_user(&ssl_version, sizeof(ssl_version), (void *)sess_ver_ptr);
        mastersecret->version = ssl_version & 0xFFFF;
        if (mastersecret->version == TLS1_3_VERSION) {
            goto tls13_path;
        }
#endif

        if (mastersecret->version == 0) {
            mastersecret->version = TLS1_2_VERSION;
        }
        mastersecret->hash_len = BORINGSSL_SSL_MAX_MASTER_KEY_LENGTH;
        ret = bpf_probe_read_user(&mastersecret->secret_,
            sizeof(mastersecret->secret_),
            (void *)(session_addr + SSL_SESSION_ST_SECRET));
        if (ret) {
            return 0;
        }
        debug_bpf_printk("bssl_do_handshake TLS1.2 master_key: %x %x %x\n",
            mastersecret->secret_[0], mastersecret->secret_[1], mastersecret->secret_[2]);
        goto emit;
    }

tls13_path:
    {
        u8 clen = 0;
        bpf_probe_read_user(&clen, 1,
            (void *)(s3_addr + BSSL__SSL3_STATE_CLIENT_TRAFFIC_SECRET_0_LEN));
        mastersecret->hash_len = clen ? clen : 32;   // both directions share the hash length

        // SSL3_STATE stores RELATIVE secrets: the *_SERVER_* macro is write_traffic_secret,
        // the *_CLIENT_* macro is read_traffic_secret. NSS keylog labels are ABSOLUTE
        // (CLIENT_TRAFFIC_SECRET_0 == the client's app secret), so map by endpoint role.
        u64 write_src = s3_addr + BSSL__SSL3_STATE_SERVER_TRAFFIC_SECRET_0;  // this endpoint writes with it
        u64 read_src  = s3_addr + BSSL__SSL3_STATE_CLIENT_TRAFFIC_SECRET_0;  // this endpoint reads with it
        u64 client_src, server_src;
#ifdef BSSL__SSL_ST_SERVER
        u8 is_server = 0;
        bpf_probe_read_user(&is_server, 1, (void *)(ssl_st_ptr + BSSL__SSL_ST_SERVER));
        if (is_server & 0x1) {
            server_src = write_src;   // a server writes with the server secret
            client_src = read_src;
        } else {
            client_src = write_src;   // a client (the Android app) writes with the client secret
            server_src = read_src;
        }
#else
        // Versions without a confirmed ssl->server offset keep the prior mapping (byte-identical).
        server_src = write_src;
        client_src = read_src;
#endif
        bpf_probe_read_user(&mastersecret->client_traffic_secret_0_,
            sizeof(mastersecret->client_traffic_secret_0_), (void *)client_src);
        bpf_probe_read_user(&mastersecret->server_traffic_secret_0_,
            sizeof(mastersecret->server_traffic_secret_0_), (void *)server_src);
        bpf_probe_read_user(&mastersecret->exporter_secret,
            sizeof(mastersecret->exporter_secret),
            (void *)(s3_addr + BSSL__SSL3_STATE_EXPORTER_SECRET));

        debug_bpf_printk("bssl_do_handshake TLS1.3 hash_len:%d client_ts: %x %x\n",
            mastersecret->hash_len,
            mastersecret->client_traffic_secret_0_[0],
            mastersecret->client_traffic_secret_0_[1]);
    }

emit:
    bpf_perf_event_output(ctx, &mastersecret_events, BPF_F_CURRENT_CPU,
        mastersecret, sizeof(struct mastersecret_bssl_t));
    return 0;
}
