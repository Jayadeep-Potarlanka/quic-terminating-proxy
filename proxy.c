#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netdb.h>
#include <time.h>

#define PROXY_PORT 4444
#define TARGET_HOST "10.68.0.110"
#define TARGET_PORT "4433"
#define CERT_FILE   "proxy.crt"
#define KEY_FILE    "proxy.key"
#define BUF_SIZE    2048

static double time_diff_ms(struct timespec *start, struct timespec *end) {
    return (end->tv_sec - start->tv_sec) * 1000.0 +
           (end->tv_nsec - start->tv_nsec) / 1000000.0;
}

// ALPN selection callback for QUIC server (proxy's server side)
static int select_alpn(SSL *ssl,
                       const unsigned char **out,
                       unsigned char *outlen,
                       const unsigned char *in,
                       unsigned int inlen,
                       void *arg)
{
    static const unsigned char alpn_test[] = { 4, 't', 'e', 's', 't' };
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              alpn_test, sizeof(alpn_test),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

void relay(SSL *client, SSL *target) {
    char buf[BUF_SIZE];
    size_t n, written;
    int client_closed = 0, target_closed = 0;

    struct timespec t_start, t_end;
    double total_client_to_target = 0.0, total_target_to_client = 0.0;
    size_t total_ct = 0, total_tc = 0;

    clock_gettime(CLOCK_MONOTONIC, &t_start);

    // Step 1: Receive filename from client and forward to server
    if (!client_closed) {
        int r = SSL_read_ex(client, buf, sizeof(buf), &n);
        if (r > 0 && n > 0) {
            if (!SSL_write_ex(target, buf, n, &written))
                printf("[PROXY] SSL_write_ex to target failed!\n");
            total_ct += written;
            printf("[PROXY] Filename relayed from client to server: %zu bytes\n", written);
        } else {
            printf("[PROXY] Failed to receive filename from client.\n");
            client_closed = 1;
            target_closed = 1;
        }
    }

    // Step 2: Relay file data from server to client
    while (!target_closed) {
        struct timespec t_chunk_start, t_chunk_end;
        int r = SSL_read_ex(target, buf, sizeof(buf), &n);
        if (r > 0 && n > 0) {
            clock_gettime(CLOCK_MONOTONIC, &t_chunk_start);
            if (!SSL_write_ex(client, buf, n, &written))
                printf("[PROXY] SSL_write_ex to client failed!\n");
            clock_gettime(CLOCK_MONOTONIC, &t_chunk_end);
            double latency = time_diff_ms(&t_chunk_start, &t_chunk_end);
            total_target_to_client += latency;
            total_tc += written;
            printf("[PROXY] Server→Client: %zu bytes relayed in %.3f ms\n", written, latency);
        } else if (r == 0) {
            printf("[PROXY] Server closed stream or EOF.\n");
            target_closed = 1;
        } else {
            int err = SSL_get_error(target, 0);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                // No data now, try later
            } else {
                printf("[PROXY] SSL_read_ex(target) error: %d\n", err);
                ERR_print_errors_fp(stderr);
                target_closed = 1;
            }
        }
        usleep(1000); // 1ms
    }

    clock_gettime(CLOCK_MONOTONIC, &t_end);
    double total_ms = time_diff_ms(&t_start, &t_end);

    printf("[PROXY] Relay loop exited.\n");
    printf("[PROXY] Total client→server relay: %zu bytes\n", total_ct);
    printf("[PROXY] Total server→client relay: %zu bytes in %.3f ms\n", total_tc, total_target_to_client);
    printf("[PROXY] Total relay session time: %.3f ms\n", total_ms);
}

int main() {
    printf("[PROXY] OpenSSL version: %s\n", OpenSSL_version(OPENSSL_VERSION));
    SSL_CTX *ctx_server = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx_server) { ERR_print_errors_fp(stderr); exit(1); }
    if (SSL_CTX_use_certificate_file(ctx_server, CERT_FILE, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx_server, KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr); exit(1);
    }
    SSL_CTX_set_alpn_select_cb(ctx_server, select_alpn, NULL);

    SSL_CTX *ctx_client = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL_CTX_set_verify(ctx_client, SSL_VERIFY_NONE, NULL);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("[PROXY] socket"); exit(1); }
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(PROXY_PORT);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        perror("[PROXY] bind");
        close(fd);
        exit(1);
    }

    SSL *listener = SSL_new_listener(ctx_server, 0);
    if (!listener) { ERR_print_errors_fp(stderr); exit(1); }
    SSL_set_fd(listener, fd);
    if (SSL_listen(listener) <= 0) {
        ERR_print_errors_fp(stderr);
        SSL_free(listener);
        exit(1);
    }

    printf("[PROXY] QUIC Proxy listening on UDP :%d ...\n", PROXY_PORT);

    while (1) {
        printf("[PROXY] Waiting for client...\n");
        SSL *client_ssl = SSL_accept_connection(listener, 0);
        if (!client_ssl) {
            printf("[PROXY] SSL_accept_connection failed!\n");
            ERR_print_errors_fp(stderr);
            continue;
        }
        printf("[PROXY] Client connected!\n");

        // ---- Setup QUIC connection to upstream server ----
        printf("[PROXY] Setting up QUIC client to upstream server...\n");

        struct addrinfo hints = {0}, *res;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(TARGET_HOST, TARGET_PORT, &hints, &res) != 0) {
            perror("[PROXY] getaddrinfo for upstream server");
            SSL_free(client_ssl);
            continue;
        }

        int target_fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (target_fd < 0) {
            perror("[PROXY] socket for upstream server");
            freeaddrinfo(res);
            SSL_free(client_ssl);
            continue;
        }
        if (connect(target_fd, res->ai_addr, res->ai_addrlen) < 0) {
            perror("[PROXY] connect to upstream server");
            close(target_fd);
            freeaddrinfo(res);
            SSL_free(client_ssl);
            continue;
        }

        BIO *bio = BIO_new_dgram(target_fd, BIO_NOCLOSE);
        SSL *target_ssl = SSL_new(ctx_client);
        SSL_set_bio(target_ssl, bio, bio);

        unsigned char alpn[] = { 4, 't', 'e', 's', 't' };
        SSL_set_alpn_protos(target_ssl, alpn, sizeof(alpn));

        BIO_ADDR *peer_addr = BIO_ADDR_new();
        if (res->ai_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
            BIO_ADDR_rawmake(peer_addr, AF_INET, &sin->sin_addr, sizeof(sin->sin_addr), ntohs(sin->sin_port));
        } else if (res->ai_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)res->ai_addr;
            BIO_ADDR_rawmake(peer_addr, AF_INET6, &sin6->sin6_addr, sizeof(sin6->sin6_addr), ntohs(sin6->sin6_port));
        } else {
            fprintf(stderr, "[PROXY] Unknown address family for upstream server\n");
            BIO_ADDR_free(peer_addr);
            freeaddrinfo(res);
            SSL_free(client_ssl); SSL_free(target_ssl);
            continue;
        }
        if (SSL_set1_initial_peer_addr(target_ssl, peer_addr) != 1) {
            fprintf(stderr, "[PROXY] SSL_set1_initial_peer_addr failed for upstream server\n");
            ERR_print_errors_fp(stderr);
        }
        BIO_ADDR_free(peer_addr);
        freeaddrinfo(res);

        printf("[PROXY] Connecting to upstream server...\n");
        if (SSL_connect(target_ssl) != 1) {
            printf("[PROXY] SSL_connect to upstream server failed!\n");
            ERR_print_errors_fp(stderr);
            SSL_free(client_ssl); SSL_free(target_ssl);
            continue;
        }
        printf("[PROXY] Connected to upstream server!\n");

        printf("[PROXY] Both handshakes complete, starting relay...\n");
        relay(client_ssl, target_ssl);

        SSL_shutdown(client_ssl);
        SSL_shutdown(target_ssl);
        SSL_free(client_ssl);
        SSL_free(target_ssl);
    }

    SSL_free(listener);
    SSL_CTX_free(ctx_server);
    SSL_CTX_free(ctx_client);
    close(fd);
    return 0;
}
