/* node.c — real end-to-end UAV / GCS endpoints over UDP sockets.
 *
 *   pqake_node provision <dir> <suite> <n_uav>          TA registration (offline), writes key files
 *   pqake_node gcs <dir> <port>                          GCS server (multi-UAV, runs until killed)
 *   pqake_node uav <dir> <idx> <host> <port> <n_hs> <mode> <n_tlm> <csv>
 *        mode: full | cached | ephemeral ; n_tlm telemetry records sent at 50 Hz after each run
 *
 * Each message is one UDP datagram (IP fragmentation handles >MTU). Retransmission: RTO 250 ms,
 * doubling, max 6 tries. The GCS answers a retransmitted M1 with its cached M2 (idempotent).
 */
#define _GNU_SOURCE
#include "pqake.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const uint8_t GCS_ID[8] = "GCS-0001";
static void uav_id(uint8_t id[8], int i) { char b[9]; snprintf(b, 9, "UAV-%04d", i); memcpy(id, b, 8); }

static int save(const char *dir, const char *name, const void *p, size_t n) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(p, 1, n, f);
    fclose(f);
    return 0;
}
static int load(const char *dir, const char *name, void *p, size_t n) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t r = fread(p, 1, n, f);
    fclose(f);
    return r == n ? 0 : -1;
}

/* on-disk party format: suite name (16) + struct bytes (pointers reset at load) */
static int save_party(const char *dir, const char *name, const pqake_party *p) {
    char buf[16] = {0};
    strncpy(buf, p->suite->name, 15);
    uint8_t *blob = malloc(16 + sizeof *p);
    memcpy(blob, buf, 16);
    memcpy(blob + 16, p, sizeof *p);
    int r = save(dir, name, blob, 16 + sizeof *p);
    free(blob);
    return r;
}
static int load_party(const char *dir, const char *name, pqake_party *p) {
    uint8_t *blob = malloc(16 + sizeof *p);
    if (load(dir, name, blob, 16 + sizeof *p)) { free(blob); return -1; }
    memcpy(p, blob + 16, sizeof *p);
    p->suite = pqake_suite_by_name((char *)blob);
    free(blob);
    pqake_party_set_clock(p, NULL, NULL);
    return p->suite ? 0 : -1;
}

static int cmd_provision(const char *dir, const char *suite, int n) {
    const pqake_suite *s = pqake_suite_by_name(suite);
    if (!s) { fprintf(stderr, "unknown suite\n"); return 1; }
    pqake_ta ta;
    pqake_ta_init(&ta, s);
    pqake_party *g = calloc(1, sizeof *g), *u = calloc(1, sizeof *u);
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    uint64_t now = (uint64_t)t.tv_sec * 1000000ull;
    pqake_party_register(g, &ta, 'G', GCS_ID, 30ull * 86400 * 1000000, now);
    for (int i = 0; i < n; i++) {
        uint8_t id[8];
        uav_id(id, i);
        pqake_party_register(u, &ta, 'U', id, 30ull * 86400 * 1000000, now);
        pqake_party_add_peer(u, g);   /* UAV holds Cert_G (incl. ek_GCS) */
        pqake_party_add_peer(g, u);   /* GCS holds Cert_U (enables cached-certificate mode) */
        char name[64];
        snprintf(name, sizeof name, "uav_%d.bin", i);
        save_party(dir, name, u);
    }
    save_party(dir, "gcs.bin", g);
    printf("provisioned suite %s: GCS + %d UAVs in %s (cert %zu B)\n", s->name, n, dir, g->cert_len);
    return 0;
}

/* ------------------------------------------------------------------ GCS */
typedef struct {
    uint8_t id[8];
    pqake_session *s;
    uint8_t m1h[32];
    uint8_t m2[PQAKE_MAX_MSG];
    size_t m2len;
    int used;
} slot;

static int cmd_gcs(const char *dir, int port) {
    pqake_party *g = calloc(1, sizeof *g);
    if (load_party(dir, "gcs.bin", g)) { fprintf(stderr, "load gcs failed\n"); return 1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int big = 1 << 22;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = INADDR_ANY};
    if (bind(fd, (void *)&a, sizeof a)) { perror("bind"); return 1; }
    static slot slots[PQAKE_MAX_PEERS];
    uint8_t in[65536], out[PQAKE_MAX_MSG], pt[PQAKE_MAX_MSG];
    fprintf(stderr, "GCS %s listening on :%d (suite %s)\n", "GCS-0001", port, g->suite->name);
    unsigned long ok = 0, rej = 0;
    for (;;) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(fd, in, sizeof in, 0, (void *)&from, &fl);
        if (n < 2) continue;
        uint8_t type = in[0];
        const uint8_t *id = type == PQAKE_MSG_M1 ? in + 3 : type == PQAKE_MSG_M3 ? in + 2 : NULL;
        slot *sl = NULL;
        if (type == PQAKE_MSG_DATA) { /* demux by source port: last slot whose addr matches */
            for (int i = 0; i < PQAKE_MAX_PEERS; i++)
                if (slots[i].used && slots[i].s->state == ST_ESTABLISHED) {
                    size_t pl = 0;
                    if (!pqake_open(slots[i].s, in, n, pt, &pl)) {
                        size_t ol = sizeof out;
                        pqake_seal(slots[i].s, pt, pl < 16 ? pl : 16, out, &ol); /* sealed ACK */
                        sendto(fd, out, ol, 0, (void *)&from, fl);
                        break;
                    }
                }
            continue;
        }
        if (!id || n < 11) continue;
        for (int i = 0; i < PQAKE_MAX_PEERS; i++)
            if (slots[i].used && !memcmp(slots[i].id, id, 8)) { sl = &slots[i]; break; }
        if (!sl) for (int i = 0; i < PQAKE_MAX_PEERS; i++)
            if (!slots[i].used) { sl = &slots[i]; sl->used = 1; memcpy(sl->id, id, 8);
                                  sl->s = calloc(1, sizeof(pqake_session)); break; }
        if (!sl) continue;
        if (type == PQAKE_MSG_M1) {
            uint8_t h[32];
            g->suite->sym->hash32(h, in, n);
            if (sl->m2len && !memcmp(h, sl->m1h, 32)) { /* retransmitted M1 */
                sendto(fd, sl->m2, sl->m2len, 0, (void *)&from, fl);
                continue;
            }
            pqake_session_init(sl->s, g, 0);
            sl->m2len = sizeof sl->m2;
            int e = pqake_gcs_process_m1(sl->s, in, n, sl->m2, &sl->m2len);
            if (e) { rej++; sl->m2len = 0; fprintf(stderr, "M1 rejected: %s\n", pqake_strerror(e)); continue; }
            memcpy(sl->m1h, h, 32);
            sendto(fd, sl->m2, sl->m2len, 0, (void *)&from, fl);
        } else if (type == PQAKE_MSG_M3) {
            if (sl->s->state == ST_ESTABLISHED) { /* duplicate M3: re-ACK */
                uint8_t ack = 0xA5; sendto(fd, &ack, 1, 0, (void *)&from, fl); continue;
            }
            int e = pqake_gcs_process_m3(sl->s, in, n);
            if (e) { rej++; fprintf(stderr, "M3 rejected: %s\n", pqake_strerror(e)); continue; }
            ok++;
            sl->m2len = 0;
            uint8_t ack = 0xA5; /* key-confirmation ACK (1 byte, lets the UAV stop retransmitting) */
            sendto(fd, &ack, 1, 0, (void *)&from, fl);
            if (ok % 100 == 0) fprintf(stderr, "GCS: %lu sessions established, %lu rejected\n", ok, rej);
        }
    }
}

/* ------------------------------------------------------------------ UAV */
static ssize_t xchg(int fd, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, int *tries,
                    uint8_t want) {
    int rto = 250;
    for (*tries = 1; *tries <= 6; (*tries)++, rto *= 2) {
        send(fd, msg, len, 0);
        struct pollfd p = {fd, POLLIN, 0};
        uint64_t deadline = pqake_now_ns() + (uint64_t)rto * 1000000;
        for (;;) {
            int64_t left = (int64_t)(deadline - pqake_now_ns()) / 1000000;
            if (left <= 0 || poll(&p, 1, (int)left) <= 0) break;
            ssize_t n = recv(fd, resp, cap, 0);
            if (n > 0 && (want == 0 || resp[0] == want)) return n;
        }
    }
    return -1;
}

static int cmd_uav(const char *dir, int idx, const char *host, int port, int nhs, const char *mode,
                   int ntlm, const char *csv) {
    pqake_party *u = calloc(1, sizeof *u);
    char name[64];
    snprintf(name, sizeof name, "uav_%d.bin", idx);
    if (load_party(dir, name, u)) { fprintf(stderr, "load %s failed\n", name); return 1; }
    uint8_t flags = !strcmp(mode, "cached") ? PQAKE_FLAG_CACHED_CERT : !strcmp(mode, "ephemeral") ? PQAKE_FLAG_EPHEMERAL : 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, host, &a.sin_addr);
    connect(fd, (void *)&a, sizeof a);
    FILE *f = fopen(csv, "a");
    setvbuf(f, NULL, _IOLBF, 0);
    pqake_session *s = calloc(1, sizeof *s);
    uint8_t m1[PQAKE_MAX_MSG], m2[65536], m3[256], tmp[65536];
    int fails = 0;
    for (int r = 0; r < nhs; r++) {
        pqake_session_init(s, u, flags);
        size_t l1 = sizeof m1, l3 = sizeof m3;
        uint64_t t0 = pqake_now_ns();
        int e = pqake_uav_build_m1(s, GCS_ID, m1, &l1);
        int tr1 = 0, tr3 = 0;
        ssize_t l2 = e ? -1 : xchg(fd, m1, l1, m2, sizeof m2, &tr1, PQAKE_MSG_M2);
        uint64_t t_m2 = pqake_now_ns();
        if (l2 > 0) e = pqake_uav_process_m2(s, m2, l2, m3, &l3);
        else e = PQAKE_ERR_STATE;
        uint64_t t_est_uav = pqake_now_ns();
        ssize_t la = e ? -1 : xchg(fd, m3, l3, tmp, sizeof tmp, &tr3, 0xA5);
        uint64_t t1 = pqake_now_ns();
        int okk = !e && la > 0;
        fails += !okk;
        /* telemetry RTT under the new session (50 Hz, 36-byte GPS-like payload) */
        double rtt_sum = 0;
        int rtt_n = 0;
        for (int k = 0; okk && k < ntlm; k++) {
            uint8_t pt[36] = {0}, rec[128], dec[128];
            memcpy(pt, &k, sizeof k);
            size_t rl = sizeof rec, dl;
            uint64_t a0 = pqake_now_ns();
            pqake_seal(s, pt, sizeof pt, rec, &rl);
            send(fd, rec, rl, 0);
            struct pollfd p = {fd, POLLIN, 0};
            if (poll(&p, 1, 500) > 0) {
                ssize_t n = recv(fd, tmp, sizeof tmp, 0);
                if (n > 0 && !pqake_open(s, tmp, n, dec, &dl)) { rtt_sum += (pqake_now_ns() - a0) / 1e3; rtt_n++; }
            }
            usleep(20000);
        }
        fprintf(f, "%s,%s,%d,%d,%d,%zu,%zd,%zu,%.3f,%.3f,%.3f,%d,%d,%.3f,%d\n", u->suite->name, mode, idx, r, okk,
                l1, l2, l3, (t_m2 - t0) / 1e3, (t_est_uav - t0) / 1e3, (t1 - t0) / 1e3, tr1, tr3,
                rtt_n ? rtt_sum / rtt_n : 0, rtt_n);
    }
    fclose(f);
    fprintf(stderr, "UAV-%04d: %d/%d handshakes ok\n", idx, nhs - fails, nhs);
    return fails ? 2 : 0;
}

int main(int argc, char **argv) {
    if (pqake_init()) return 1;
    if (argc >= 5 && !strcmp(argv[1], "provision")) return cmd_provision(argv[2], argv[3], atoi(argv[4]));
    if (argc >= 4 && !strcmp(argv[1], "gcs")) return cmd_gcs(argv[2], atoi(argv[3]));
    if (argc >= 10 && !strcmp(argv[1], "uav"))
        return cmd_uav(argv[2], atoi(argv[3]), argv[4], atoi(argv[5]), atoi(argv[6]), argv[7], atoi(argv[8]), argv[9]);
    fprintf(stderr, "usage: see header of node.c\n");
    return 1;
}
