/* tls_hs.c — TLS 1.3 mutual-authentication handshake benchmark (baseline, same netem testbed).
 * Built against OpenSSL 3.6 (native ML-KEM / ML-DSA) + oqs-provider (Falcon certificates).
 *
 *   tls_hs server <port> <ca.crt> <cert> <key> <groups> [tickets: 0 none, 1 stateless, 2 stateful]
 *   tls_hs client <host> <port> <ca.crt> <cert> <key> <groups> <n> <out.csv> [resume 0|1] [gap_ms] [deadline_s]
 *
 * Client metrics per handshake (new TCP connection each time):
 *   ms_keys      : connect() start -> SSL_connect() returned (client has traffic keys; incl. TCP 1-RTT)
 *   ms_confirmed : -> first application byte from the server after its SSL_accept() succeeded
 *                  (server has verified the client certificate; comparable to pqlink's ACK)
 *   tls_bytes_tx/rx : TLS record bytes written/read by the client during the handshake
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
static void load_providers(void) {
    if (!OSSL_PROVIDER_load(NULL, "default")) { ERR_print_errors_fp(stderr); exit(1); }
    if (!OSSL_PROVIDER_load(NULL, "oqsprovider")) fprintf(stderr, "warning: oqsprovider not loaded\n");
}
static SSL_CTX *mkctx(int server, const char *ca, const char *cert, const char *key, const char *groups, int tickets) {
    SSL_CTX *c = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION);
    if (SSL_CTX_use_certificate_chain_file(c, cert) != 1 || SSL_CTX_use_PrivateKey_file(c, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_load_verify_locations(c, ca, NULL) != 1 || SSL_CTX_set1_groups_list(c, groups) != 1) {
        ERR_print_errors_fp(stderr);
        exit(1);
    }
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    if (server) {
        SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_SERVER);
        /* required for resumption when client certificates are verified */
        SSL_CTX_set_session_id_context(c, (const unsigned char *)"uavgcs", 6);
        /* tickets only when the run measures resumption: OpenSSL embeds the client certificate in the
           ticket, which would otherwise inflate the full-handshake byte count */
        SSL_CTX_set_num_tickets(c, tickets ? 1 : 0);
        /* tickets==2: stateful TLS 1.3 tickets (server-side session cache; ticket = session id), the
           closest analogue of PQ-AKE's server-side single-use ticket store */
        if (tickets == 2) SSL_CTX_set_options(c, SSL_OP_NO_TICKET);
    } else {
        SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_CLIENT);
    }
    return c;
}

/* one thread per connection (OpenSSL SSL_CTX is thread-safe): concurrent handshakes from many UAVs
   are served in parallel, so the baseline is not penalised by a blocking accept loop */
typedef struct { SSL_CTX *c; int s; } conn_t;
static void *serve_conn(void *arg) {
    conn_t *k = arg;
    SSL *ssl = SSL_new(k->c);
    SSL_set_fd(ssl, k->s);
    if (SSL_accept(ssl) == 1) {
        char b = 'A';
        SSL_write(ssl, &b, 1); /* confirmation byte: client authenticated */
        char r;
        SSL_read(ssl, &r, 1); /* wait for client close */
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(k->s);
    free(k);
    return NULL;
}

static int server(int port, const char *ca, const char *cert, const char *key, const char *groups, int tickets) {
    SSL_CTX *c = mkctx(1, ca, cert, key, groups, tickets);
    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 1024)) { perror("bind"); return 1; }
    signal(SIGPIPE, SIG_IGN);
    for (;;) {
        int s = accept(ls, NULL, NULL);
        if (s < 0) continue;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct timeval tv = {60, 0};
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        conn_t *k = malloc(sizeof *k);
        k->c = c;
        k->s = s;
        pthread_t th;
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &at, serve_conn, k)) { close(s); free(k); }
        pthread_attr_destroy(&at);
    }
}

static int client(const char *host, int port, const char *ca, const char *cert, const char *key, const char *groups,
                  int n, const char *out, int resume, int gap_ms, int deadline_s) {
    SSL_CTX *c = mkctx(0, ca, cert, key, groups, 0);
    FILE *f = fopen(out, "w");
    fprintf(f, "i,groups,resumed,ms_keys,ms_confirmed,tls_bytes_tx,tls_bytes_rx,result\n");
    SSL_SESSION *sess = NULL;
    signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < n + (resume ? 1 : 0); i++) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
        inet_pton(AF_INET, host, &a.sin_addr);
        double t0 = now_ms();
        int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct timeval tv = {deadline_s, 0}; /* bounds connect() (SO_SNDTIMEO) and every read */
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        const char *res = "ok";
        double tk = -1, tc = -1;
        SSL *ssl = NULL;
        if (connect(s, (struct sockaddr *)&a, sizeof a)) res = "connect_fail";
        else {
            ssl = SSL_new(c);
            SSL_set_fd(ssl, s);
            if (resume && sess) SSL_set_session(ssl, sess);
            if (SSL_connect(ssl) != 1) {
                res = "tls_fail";
                ERR_print_errors_fp(stderr);
            }
            else {
                tk = now_ms() - t0;
                char b;
                if (SSL_read(ssl, &b, 1) != 1) res = "noconfirm";
                else tc = now_ms() - t0;
                /* the TLS 1.3 ticket arrives after the handshake; read it before saving the session */
                if (resume) {
                    SSL_SESSION *ns = SSL_get1_session(ssl);
                    if (ns) { if (sess) SSL_SESSION_free(sess); sess = ns; }
                }
            }
        }
        unsigned long tx = ssl ? BIO_number_written(SSL_get_wbio(ssl)) : 0;
        unsigned long rx = ssl ? BIO_number_read(SSL_get_rbio(ssl)) : 0;
        int resumed = ssl ? SSL_session_reused(ssl) : 0;
        if (!(resume && i == 0)) /* first connection of a resumption run only obtains the ticket */
            fprintf(f, "%d,%s,%d,%.4f,%.4f,%lu,%lu,%s\n", i, groups, resumed, tk, tc, tx, rx, res);
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
        close(s);
        if (gap_ms > 0) usleep((useconds_t)gap_ms * 1000);
    }
    fclose(f);
    return 0;
}

int main(int argc, char **argv) {
    load_providers();
    if (argc >= 7 && !strcmp(argv[1], "server")) return server(atoi(argv[2]), argv[3], argv[4], argv[5], argv[6], argc > 7 ? atoi(argv[7]) : 0);
    if (argc >= 10 && !strcmp(argv[1], "client"))
        return client(argv[2], atoi(argv[3]), argv[4], argv[5], argv[6], argv[7], atoi(argv[8]), argv[9],
                      argc > 10 ? atoi(argv[10]) : 0, argc > 11 ? atoi(argv[11]) : 20, argc > 12 ? atoi(argv[12]) : 30);
    fprintf(stderr, "usage: see header\n");
    return 2;
}
