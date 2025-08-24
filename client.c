#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>

#define PROXY_HOST "10.68.0.110"
#define PROXY_PORT "4444"
#define BUF_SIZE 2048

static double time_diff_ms(struct timespec *start, struct timespec *end) {
    return (end->tv_sec - start->tv_sec) * 1000.0 +
           (end->tv_nsec - start->tv_nsec) / 1000000.0;
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        printf("Usage: %s <filename-to-request>\n", argv[0]);
        return 1;
    }
    const char *filename = argv[1];

    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) { ERR_print_errors_fp(stderr); exit(1); }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(PROXY_HOST, PROXY_PORT, &hints, &res) != 0) {
        perror("[CLIENT] getaddrinfo");
        exit(1);
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        perror("[CLIENT] socket");
        freeaddrinfo(res);
        exit(1);
    }
    if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        perror("[CLIENT] connect");
        close(fd);
        freeaddrinfo(res);
        exit(1);
    }

    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    SSL *ssl = SSL_new(ctx);
    SSL_set_bio(ssl, bio, bio);

    unsigned char alpn[] = { 4, 't', 'e', 's', 't' };
    SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));

    BIO_ADDR *peer_addr = BIO_ADDR_new();
    if (res->ai_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
        BIO_ADDR_rawmake(peer_addr, AF_INET, &sin->sin_addr, sizeof(sin->sin_addr), ntohs(sin->sin_port));
    } else if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)res->ai_addr;
        BIO_ADDR_rawmake(peer_addr, AF_INET6, &sin6->sin6_addr, sizeof(sin6->sin6_addr), ntohs(sin6->sin6_port));
    }
    if (SSL_set1_initial_peer_addr(ssl, peer_addr) != 1) {
        fprintf(stderr, "[CLIENT] SSL_set1_initial_peer_addr failed\n");
        ERR_print_errors_fp(stderr);
        BIO_ADDR_free(peer_addr);
        freeaddrinfo(res);
        close(fd);
        exit(1);
    }
    BIO_ADDR_free(peer_addr);
    freeaddrinfo(res);

    if (SSL_connect(ssl) != 1) {
        printf("[CLIENT] SSL_connect failed!\n");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(fd);
        exit(1);
    }
    printf("[CLIENT] Connected to server!\n");

    struct timespec t_start, t_fname_sent, t_recv_start, t_recv_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);

    // Step 1: Send filename
    size_t written;
    if (!SSL_write_ex(ssl, filename, strlen(filename), &written) || written != strlen(filename)) {
        printf("[CLIENT] Failed to send filename.\n");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &t_fname_sent);
    printf("[CLIENT] Filename send latency: %.3f ms\n", time_diff_ms(&t_start, &t_fname_sent));

    // Step 2: Receive file data
    FILE *fp = fopen("received_file.txt", "wb");
    if (!fp) {
        perror("[CLIENT] fopen");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
        return 1;
    }

    char buf[BUF_SIZE];
    size_t n, total_recv = 0;
    clock_gettime(CLOCK_MONOTONIC, &t_recv_start);
    while (SSL_read_ex(ssl, buf, sizeof(buf), &n) && n > 0) {
        struct timespec t_chunk_start, t_chunk_end;
        clock_gettime(CLOCK_MONOTONIC, &t_chunk_start);
        fwrite(buf, 1, n, fp);
        clock_gettime(CLOCK_MONOTONIC, &t_chunk_end);
//        printf("[CLIENT] Chunk of %zu bytes received and written in %.3f ms\n", n, time_diff_ms(&t_chunk_start, &t_chunk_end));
        total_recv += n;
    }
    clock_gettime(CLOCK_MONOTONIC, &t_recv_end);
    fclose(fp);

    printf("[CLIENT] File received and saved as received_file.txt (%zu bytes)\n", total_recv);
    printf("[CLIENT] File receive latency: %.3f ms\n", time_diff_ms(&t_recv_start, &t_recv_end));
    printf("[CLIENT] Total latency (filename send to file received): %.3f ms\n", time_diff_ms(&t_fname_sent, &t_recv_end));

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    return 0;
}
