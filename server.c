#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>

#define SERVER_PORT 4433
#define CERT_FILE   "server.crt"
#define KEY_FILE    "server.key"
#define BUF_SIZE    2048

static const unsigned char alpn_test[] = { 4, 't', 'e', 's', 't' };

static int select_alpn(SSL *ssl,
                       const unsigned char **out,
                       unsigned char *outlen,
                       const unsigned char *in,
                       unsigned int inlen,
                       void *arg)
{
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              alpn_test, sizeof(alpn_test),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static double time_diff_ms(struct timespec *start, struct timespec *end) {
    return (end->tv_sec - start->tv_sec) * 1000.0 +
           (end->tv_nsec - start->tv_nsec) / 1000000.0;
}

int main() {
    printf("[SERVER] OpenSSL version: %s\n", OpenSSL_version(OPENSSL_VERSION));
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) { ERR_print_errors_fp(stderr); exit(1); }
    if (SSL_CTX_use_certificate_file(ctx, CERT_FILE, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, KEY_FILE, SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr); exit(1);
    }
    SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("[SERVER] socket"); exit(1); }
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(SERVER_PORT);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        perror("[SERVER] bind");
        close(fd);
        exit(1);
    }

    SSL *listener = SSL_new_listener(ctx, 0);
    if (!listener) { ERR_print_errors_fp(stderr); exit(1); }
    SSL_set_fd(listener, fd);

    if (SSL_listen(listener) <= 0) {
        ERR_print_errors_fp(stderr);
        SSL_free(listener);
        exit(1);
    }

    printf("[SERVER] QUIC File Server listening on UDP :%d ...\n", SERVER_PORT);

    while (1) {
        printf("[SERVER] Waiting for client...\n");
        SSL *client_ssl = SSL_accept_connection(listener, 0);
        if (!client_ssl) {
            printf("[SERVER] SSL_accept_connection failed!\n");
            ERR_print_errors_fp(stderr);
            continue;
        }
        printf("[SERVER] Client connected!\n");

        struct timespec t_start, t_fname_end, t_send_start, t_send_end;
        clock_gettime(CLOCK_MONOTONIC, &t_start);

        // Step 1: Receive filename
        char fname[256] = {0};
        size_t fname_len = 0;
        if (!SSL_read_ex(client_ssl, fname, sizeof(fname)-1, &fname_len) || fname_len == 0) {
            printf("[SERVER] Failed to receive filename.\n");
            SSL_shutdown(client_ssl);
            SSL_free(client_ssl);
            continue;
        }
        fname[fname_len] = 0;
        clock_gettime(CLOCK_MONOTONIC, &t_fname_end);
        printf("[SERVER] Client requested file: %s\n", fname);
        printf("[SERVER] Filename receive latency: %.3f ms\n", time_diff_ms(&t_start, &t_fname_end));

        // Step 2: Open and send file
        FILE *fp = fopen(fname, "rb");
        if (!fp) {
            printf("[SERVER] File not found: %s\n", fname);
            SSL_shutdown(client_ssl);
            SSL_free(client_ssl);
            continue;
        }

        char buf[BUF_SIZE];
        size_t read_bytes, written, total_sent = 0;
        clock_gettime(CLOCK_MONOTONIC, &t_send_start);
        while ((read_bytes = fread(buf, 1, sizeof(buf), fp)) > 0) {
            struct timespec t_chunk_start, t_chunk_end;
            clock_gettime(CLOCK_MONOTONIC, &t_chunk_start);
            if (!SSL_write_ex(client_ssl, buf, read_bytes, &written) || written != read_bytes) {
                printf("[SERVER] SSL_write_ex failed!\n");
                ERR_print_errors_fp(stderr);
                break;
            }
            clock_gettime(CLOCK_MONOTONIC, &t_chunk_end);
            printf("[SERVER] Chunk of %zu bytes sent in %.3f ms\n", written, time_diff_ms(&t_chunk_start, &t_chunk_end));
            total_sent += written;
        }
        clock_gettime(CLOCK_MONOTONIC, &t_send_end);
        fclose(fp);

        printf("[SERVER] File transfer complete: %s (%zu bytes)\n", fname, total_sent);
        printf("[SERVER] File send latency: %.3f ms\n", time_diff_ms(&t_send_start, &t_send_end));
        printf("[SERVER] Total latency (filename recv to file sent): %.3f ms\n", time_diff_ms(&t_fname_end, &t_send_end));

        SSL_shutdown(client_ssl);
        SSL_free(client_ssl);
    }

    SSL_free(listener);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}
