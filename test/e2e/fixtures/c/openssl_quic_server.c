// Single-connection loopback peer for the OpenSSL native QUIC keylog E2E.
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                       const unsigned char *in, unsigned int in_len, void *arg) {
    static const char name[] = "ecapture-e2e";
    (void)ssl;
    (void)arg;
    if (in_len != sizeof(name) || in[0] != sizeof(name) - 1 ||
        memcmp(in + 1, name, sizeof(name) - 1) != 0)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = in + 1;
    *out_len = in[0];
    return SSL_TLSEXT_ERR_OK;
}

static int exchange(SSL *conn, const char *token) {
    char expected[256], response[256], buf[256];
    int request_len = snprintf(expected, sizeof(expected), "%s_REQ\n", token);
    int response_len = snprintf(response, sizeof(response), "%s_RESP\n", token);
    if (request_len < 0 || (size_t)request_len >= sizeof(expected) ||
        response_len < 0 || (size_t)response_len >= sizeof(response))
        return 0;

    // The newline delimits a request even when s_client keeps stdin open.
    size_t offset = 0, count;
    while (offset < (size_t)request_len) {
        if (!SSL_read_ex(conn, buf, (size_t)request_len - offset, &count) ||
            memcmp(buf, expected + offset, count) != 0)
            return 0;
        offset += count;
    }
    if (!SSL_write_ex(conn, response, (size_t)response_len, &count) ||
        count != (size_t)response_len || !SSL_stream_conclude(conn, 0))
        return 0;
    int status;
    do {
        status = SSL_shutdown(conn);
    } while (status == 0);
    return status == 1;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s CERT KEY TOKEN\n", argv[0]);
        return 2;
    }
    alarm(60);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t addr_len = sizeof(addr);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        getsockname(fd, (struct sockaddr *)&addr, &addr_len) < 0) {
        perror("QUIC fixture socket");
        return 1;
    }

    int ok = 0;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    SSL *listener = NULL, *conn = NULL;
    if (ctx == NULL || !SSL_CTX_use_certificate_chain_file(ctx, argv[1]) ||
        !SSL_CTX_use_PrivateKey_file(ctx, argv[2], SSL_FILETYPE_PEM))
        goto done;
    SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
    listener = SSL_new_listener(ctx, 0);
    if (listener == NULL || !SSL_set_fd(listener, fd) || !SSL_listen(listener))
        goto done;
    printf("%u\n", (unsigned)ntohs(addr.sin_port));
    if (fflush(stdout) != 0)
        goto done;
    conn = SSL_accept_connection(listener, 0);
    ok = conn != NULL && exchange(conn, argv[3]);

done:
    if (!ok) {
        fprintf(stderr, "QUIC fixture exchange failed\n");
        ERR_print_errors_fp(stderr);
    }
    SSL_free(conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    close(fd);
    return !ok;
}
