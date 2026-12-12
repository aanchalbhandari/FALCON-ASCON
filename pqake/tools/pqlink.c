#define _GNU_SOURCE
#define OPENSSL_SUPPRESS_DEPRECATED
/* pqlink.c — secure MAVLink link bridge for the UAV <-> GCS PQ-AKE (Gazebo/PX4 integration).
 *
 *   PX4 (MAVLink/UDP) <-> [pqlink uav] ==== emulated radio link (netns + netem) ==== [pqlink gcs] <-> GCS app
 *
 * The local sockets (PX4 / GCS-app side) are opened in the caller's network namespace; the
 * process then joins the link namespace (--userns/--netns) and opens the link socket there, so
 * only the radio hop traverses the emulated link.
 *
 * Link datagram types (first byte):
 *   0x01/0x02/0x03/0x05/0x06  protocol messages M1/M2/M3/R1/R2 (raw transport, IP fragmentation)
 *   0x04  DATA record (pqake_seal: type|seq|AEAD|tag, 25 B overhead)
 *   0x10  FRAG  type|mtype|mseq(2)|idx|total|chunk          (app-level fragmentation)
 *   0x11  NACK  type|mseq(2)|bitmap(32)                     (selective repeat)
 *   0x12  ACK   GCS confirms M3 (session usable)
 *   0x13  HINT  GCS -> UAV unauthenticated hint: err(1) (ticket rejected / auth failures)
 *   0x20  PLAIN datagram (no security baseline)
 *   0x21  MAVSIGN  type|linkid|ts48|payload|tag6  (MAVLink-2-signing-equivalent: auth+replay,
 *         no confidentiality, pre-shared key; 13 B overhead like MAVLink 2 signing)
 *
 * Commands:
 *   pqlink provision <dir> <suite> <n_uav> [kem_only]
 *   pqlink uav --dir D --idx I --suite S --mode M [options]
 *   pqlink gcs --dir D --suite S --mode M --n-uav N [options]
 */
#include "pqake.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/sha.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAXDG 65536
#define MAX_FRAGS 256
#define MAX_PEERS 512

/* ------------------------------------------------------------------ options */
typedef struct {
    const char *dir, *suite, *mode, *log, *userns, *netns;
    int idx, n_uav;
    char local_bind[64], local_peer[64], link_bind[64], link_peer[64];
    int local_base; /* gcs: app-facing port base (port+idx), 0 = no forwarding */
    int frag;       /* 0 = raw transport, else fragment payload size */
    int rto_ms, max_tries, nack_ms, ack_wait_ms, rto_min_ms, rto_fixed;
    int record_frame;
    double rekey_s, duration_s, keymismatch_s, hs_gap_s, start_delay_s, hs_deadline_s;
    int handshakes; /* uav benchmark mode */
    int hs_kind;    /* 0 full, 1 resume (after a first full) */
    int pktlog;
    int skew_ms;
    int link_kbps;  /* 0 = unknown; else nominal link rate hint (see ser_ns) */
    int idx_from_ip;
    int require_eph;
} opts_t;
/* retransmission timer: RFC 6298-style (initial 1 s, SRTT/RTTVAR, Karn's rule, 200 ms floor as in
   Linux TCP) unless --rto-fixed 1, in which case rto_ms / ack_wait_ms are used as constant initial values */
static opts_t O = {.rto_ms = 1000, .max_tries = 6, .nack_ms = 60, .ack_wait_ms = 1000, .rto_min_ms = 200, .skew_ms = 2000,
                   .hs_gap_s = 0.05};

/* Optional rate hint (--link-kbps K, off by default; a telemetry radio knows its air rate). With it the
   initial retransmission timeout (before any RTT sample) also covers the serialisation time of the message
   and of a reply of equal size, and the receiver's fragment-gap (NACK) timer waits at least 2.5 fragment
   serialisation times, so queueing on a narrowband link is not mistaken for loss. Without the hint the
   timers are exactly the defaults above. */
static uint64_t ser_ns(size_t bytes) { return O.link_kbps > 0 ? (uint64_t)(bytes * 8e6 / O.link_kbps) : 0; }
static size_t wire_bytes(size_t len) { /* L2 bytes of one protocol message (Ethernet+IPv4+UDP framing) */
    if (O.frag) { size_t n = (len + O.frag - 1) / O.frag; return len + n * (6 + 8 + 20 + 14); }
    size_t n = (len + 8 + 1479) / 1480; return len + 8 + n * (20 + 14);
}
static uint64_t nack_wait_ns(void) {
    uint64_t w = (uint64_t)O.nack_ms * 1000000ull, s = ser_ns((size_t)O.frag + 6 + 8 + 20 + 14) * 5 / 2;
    return s > w ? s : w;
}

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static uint64_t now_ns(void) { return pqake_now_ns(); }
static double ms(uint64_t ns) { return ns / 1e6; }

/* ------------------------------------------------------------- provisioning */
static void path(char *o, size_t n, const char *dir, const char *name) { snprintf(o, n, "%s/%s", dir, name); }

typedef struct {
    uint8_t role, kem_only, suite_id;
    uint8_t id[PQAKE_ID_LEN];
    uint16_t cert_len;
} pf_hdr;

static int save_party(const char *dir, const char *name, const pqake_party *p) {
    char fn[512];
    path(fn, sizeof fn, dir, name);
    FILE *f = fopen(fn, "wb");
    if (!f) return -1;
    const pqake_suite *s = p->suite;
    pf_hdr h = {p->role, (uint8_t)p->kem_only_cert, s->id, {0}, (uint16_t)p->cert_len};
    memcpy(h.id, p->id, PQAKE_ID_LEN);
    fwrite(&h, sizeof h, 1, f);
    fwrite(p->ek, 1, s->kem->pk_len, f);
    fwrite(p->dk, 1, s->kem->sk_len, f);
    fwrite(p->vk, 1, s->sig->pk_len, f);
    fwrite(p->sk, 1, s->sig->sk_len, f);
    fwrite(p->cert, 1, p->cert_len, f);
    fwrite(p->ta_vk, 1, s->sig->pk_len, f);
    fclose(f);
    return 0;
}
static pqake_party *load_party(const char *dir, const char *name) {
    char fn[512];
    path(fn, sizeof fn, dir, name);
    FILE *f = fopen(fn, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", fn); return NULL; }
    pf_hdr h;
    if (fread(&h, sizeof h, 1, f) != 1) { fclose(f); return NULL; }
    const pqake_suite *s = pqake_suite_by_id(h.suite_id);
    pqake_party *p = calloc(1, sizeof *p);
    p->suite = s;
    p->role = h.role;
    p->kem_only_cert = h.kem_only;
    memcpy(p->id, h.id, PQAKE_ID_LEN);
    size_t ok = fread(p->ek, 1, s->kem->pk_len, f) + fread(p->dk, 1, s->kem->sk_len, f) +
                fread(p->vk, 1, s->sig->pk_len, f) + fread(p->sk, 1, s->sig->sk_len, f);
    p->cert_len = h.cert_len;
    ok += fread(p->cert, 1, p->cert_len, f) + fread(p->ta_vk, 1, s->sig->pk_len, f);
    fclose(f);
    (void)ok;
    uint8_t hh[32];
    s->sym->hash32(hh, p->cert, p->cert_len);
    memcpy(p->cert_fp, hh, PQAKE_FP_LEN);
    p->skew_us = (uint64_t)O.skew_ms * 1000;
    p->ticket_lifetime_us = 3600ull * 1000000ull;
    pqake_party_set_clock(p, NULL, NULL);
    return p;
}
static void add_peer_from(pqake_party *p, const pqake_party *q) { pqake_party_add_peer(p, q); }

static int cmd_provision(const char *dir, const char *suite, int n, int kem_only) {
    const pqake_suite *s = pqake_suite_by_name(suite);
    if (!s) { fprintf(stderr, "unknown suite %s\n", suite); return 1; }
    mkdir(dir, 0700);
    pqake_ta ta;
    pqake_ta_init(&ta, s);
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    uint64_t now = (uint64_t)t.tv_sec * 1000000ull;
    pqake_party *p = calloc(1, sizeof *p);
    uint8_t id[8] = {'G', 'C', 'S', '-', '0', '0', '0', '1'};
    pqake_party_register_ex(p, &ta, 'G', id, 30ull * 86400 * 1000000, now, kem_only);
    save_party(dir, "gcs.bin", p);
    for (int i = 0; i < n; i++) {
        char nm[32];
        char idb[16];
        snprintf(idb, sizeof idb, "U%07d", i);
        memcpy(id, idb, 8);
        pqake_party_register_ex(p, &ta, 'U', id, 30ull * 86400 * 1000000, now, kem_only);
        snprintf(nm, sizeof nm, "uav%d.bin", i);
        save_party(dir, nm, p);
    }
    /* MAVLink-2-signing baseline: 32-byte pre-shared secret */
    uint8_t psk[32];
    FILE *r = fopen("/dev/urandom", "rb");
    if (!r || fread(psk, 1, 32, r) != 32) return 1;
    fclose(r);
    char fn[512];
    path(fn, sizeof fn, dir, "mavsign.key");
    FILE *f = fopen(fn, "wb");
    fwrite(psk, 1, 32, f);
    fclose(f);
    printf("provisioned %s: GCS + %d UAVs (%s certs, cert %zu B) in %s\n", s->name, n,
           kem_only ? "KEM-only" : "KEM+SIG", p->cert_len, dir);
    free(p);
    return 0;
}

/* ------------------------------------------------------------------ modes */
typedef enum { MODE_PLAIN, MODE_MAVSIGN, MODE_PQ } mode_kind;
static mode_kind g_kind;
static uint8_t g_flags;     /* PQ-AKE flags for full handshakes */
static int g_ticket;        /* use tickets for rekey/reconnect */
static int g_resume_eph;    /* resumption with PSK + ML-KEM */
static uint8_t g_psk[32];

static int parse_mode(const char *m) {
    char buf[128];
    snprintf(buf, sizeof buf, "%s", m);
    char *plus = strchr(buf, '+');
    if (plus) {
        *plus = 0;
        if (!strcmp(plus + 1, "tk")) g_ticket = 1;
        else if (!strcmp(plus + 1, "tkeph")) g_ticket = g_resume_eph = 1;
        else return -1;
    }
    if (!strcmp(buf, "plain")) { g_kind = MODE_PLAIN; return 0; }
    if (!strcmp(buf, "mavsign")) { g_kind = MODE_MAVSIGN; return 0; }
    g_kind = MODE_PQ;
    static const struct { const char *n; uint8_t f; } T[] = {
        {"sig-full", 0}, {"sig-cached", PQAKE_FLAG_CACHED_CERT}, {"sig-eph", PQAKE_FLAG_EPHEMERAL},
        {"sig-eph-cached", PQAKE_FLAG_EPHEMERAL | PQAKE_FLAG_CACHED_CERT},
        {"kem-full", PQAKE_FLAG_KEMAUTH}, {"kem-cached", PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_CACHED_CERT},
        {"kem-eph", PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_EPHEMERAL},
        {"kem-eph-cached", PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_EPHEMERAL | PQAKE_FLAG_CACHED_CERT}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++)
        if (!strcmp(buf, T[i].n)) { g_flags = T[i].f | (g_ticket ? PQAKE_FLAG_TICKET : 0); return 0; }
    return -1;
}

/* --------------------------------------------------------------- sockets */
static int parse_addr(const char *s, struct sockaddr_in *a) {
    char h[64];
    snprintf(h, sizeof h, "%s", s);
    char *c = strrchr(h, ':');
    if (!c) return -1;
    *c = 0;
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)atoi(c + 1));
    return inet_pton(AF_INET, h, &a->sin_addr) == 1 ? 0 : -1;
}
static int udp_bind(const char *spec) {
    struct sockaddr_in a;
    if (parse_addr(spec, &a)) { fprintf(stderr, "bad address %s\n", spec); exit(2); }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1, sz = 4 << 20;
    /* SO_REUSEADDR only for fixed ports: with port 0 Linux may hand the same ephemeral port to several
       SO_REUSEADDR sockets, so two UAV processes behind one address would share a 4-tuple at the GCS */
    if (a.sin_port) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    if (bind(fd, (struct sockaddr *)&a, sizeof a)) { perror(spec); exit(2); }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}
static int join_ns(void) {
    if (O.userns) {
        int fd = open(O.userns, O_RDONLY);
        if (fd < 0 || setns(fd, CLONE_NEWUSER)) { perror("setns user"); return -1; }
        close(fd);
    }
    if (O.netns) {
        int fd = open(O.netns, O_RDONLY);
        if (fd < 0 || setns(fd, CLONE_NEWNET)) { perror("setns net"); return -1; }
        close(fd);
    }
    return 0;
}

/* link byte counters */
static uint64_t g_link_tx_bytes, g_link_rx_bytes, g_link_tx_pkts, g_link_rx_pkts;
static int g_linkfd;
static void link_send(const struct sockaddr_in *to, const uint8_t *b, size_t n) {
    if (sendto(g_linkfd, b, n, 0, (const struct sockaddr *)to, sizeof *to) >= 0) {
        g_link_tx_bytes += n;
        g_link_tx_pkts++;
    }
}

/* ------------------------------------------------------- message transport */
typedef struct { /* last message sent (for NACK / retransmission) */
    uint8_t buf[PQAKE_MAX_MSG];
    size_t len;
    uint16_t mseq;
    int valid;
} outmsg;
typedef struct { /* fragment reassembly */
    uint8_t buf[PQAKE_MAX_MSG];
    uint8_t got[MAX_FRAGS];
    int total, have;
    uint16_t mseq;
    uint8_t mtype;
    size_t len;
    int active, nacks;
    uint64_t nack_at;
} reasm;

static uint16_t g_mseq = 1;
static void send_frags(const struct sockaddr_in *to, outmsg *m, const uint8_t *missing_bitmap) {
    int total = (int)((m->len + O.frag - 1) / O.frag);
    uint8_t pkt[MAXDG];
    for (int i = 0; i < total; i++) {
        if (missing_bitmap && (missing_bitmap[i / 8] >> (i % 8) & 1)) continue; /* receiver has it */
        size_t off = (size_t)i * O.frag, cl = m->len - off < (size_t)O.frag ? m->len - off : (size_t)O.frag;
        pkt[0] = 0x10;
        pkt[1] = m->buf[0];
        pkt[2] = (uint8_t)(m->mseq >> 8);
        pkt[3] = (uint8_t)m->mseq;
        pkt[4] = (uint8_t)i;
        pkt[5] = (uint8_t)total;
        memcpy(pkt + 6, m->buf + off, cl);
        link_send(to, pkt, cl + 6);
    }
}
/* send a protocol message (new = fresh sequence number) */
static void send_msg(const struct sockaddr_in *to, outmsg *m, const uint8_t *b, size_t n, int fresh) {
    if (b) { memcpy(m->buf, b, n); m->len = n; m->valid = 1; }
    if (fresh) m->mseq = g_mseq++;
    if (!O.frag) link_send(to, m->buf, m->len);
    else send_frags(to, m, NULL);
}
/* feed a FRAG; returns 1 when a complete message is available in r->buf/len */
static int reasm_feed(reasm *r, const uint8_t *p, size_t n, uint64_t now) {
    if (n < 7) return 0;
    uint16_t mseq = (uint16_t)(p[2] << 8 | p[3]);
    int idx = p[4], total = p[5];
    if (total == 0 || idx >= total) return 0;
    if (!r->active || r->mseq != mseq) {
        if (r->active && r->mseq == mseq) {}
        memset(r->got, 0, sizeof r->got);
        r->active = 1; r->mseq = mseq; r->total = total; r->have = 0; r->len = 0; r->nacks = 0;
        r->mtype = p[1];
    }
    if (r->have == r->total) return 0; /* already complete (duplicate fragment) */
    size_t cl = n - 6;
    if (!r->got[idx]) {
        memcpy(r->buf + (size_t)idx * O.frag, p + 6, cl);
        r->got[idx] = 1;
        r->have++;
        if (idx == total - 1) r->len = (size_t)idx * O.frag + cl;
    }
    if (r->have == r->total) { r->nack_at = 0; return 1; }
    r->nack_at = now + nack_wait_ns();
    return 0;
}
static void send_nack(const struct sockaddr_in *to, reasm *r) {
    uint8_t pkt[3 + 32] = {0x11, (uint8_t)(r->mseq >> 8), (uint8_t)r->mseq};
    for (int i = 0; i < r->total; i++)
        if (r->got[i]) pkt[3 + i / 8] |= (uint8_t)(1 << (i % 8));
    link_send(to, pkt, sizeof pkt);
    r->nacks++;
}

/* --------------------------------------------------------------- logging */
static FILE *g_hslog, *g_pktlog, *g_evlog;
/* FNV-1a 64 of the plaintext datagram: lets the analysis match a packet's UAV-side and GCS-side log
   entries in every mode (plain / mavsign / PQ), independent of per-mode sequence numbers */
static unsigned long long h64(const uint8_t *p, size_t n) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ull; }
    return (unsigned long long)h;
}
static void open_logs(const char *role) {
    if (!O.log) return;
    char fn[600];
    snprintf(fn, sizeof fn, "%s_hs.csv", O.log);
    g_hslog = fopen(fn, "w");
    setvbuf(g_hslog, NULL, _IOFBF, 1 << 16);
    if (!strcmp(role, "uav"))
        fprintf(g_hslog, "uav,attempt,kind,mode,suite,start_ns,m1_sent_ns,m2_rcvd_ns,m3_sent_ns,ack_ns,ms_keys,ms_confirmed,"
                         "tries_m1,tries_m3,bytes_m1,bytes_m2,bytes_m3,link_tx,link_rx,pkts_tx,pkts_rx,nacks,result,err,"
                         "cpu_ns,refreshes,srtt_ms\n");
    else
        fprintf(g_hslog, "uav,kind,mode,suite,t_ns,stage,proc_ns,result,err\n");
    if (O.pktlog) {
        snprintf(fn, sizeof fn, "%s_pkt.csv", O.log);
        g_pktlog = fopen(fn, "w");
        setvbuf(g_pktlog, NULL, _IOFBF, 1 << 20);
        fprintf(g_pktlog, "uav,dir,epoch,seq,t_in_ns,t_out_ns,len_in,len_out,h64\n");
    }
    snprintf(fn, sizeof fn, "%s_ev.csv", O.log);
    g_evlog = fopen(fn, "w");
    setvbuf(g_evlog, NULL, _IOLBF, 1 << 14);
    fprintf(g_evlog, "t_ns,uav,event,detail\n");
}
static void ev(int uav, const char *e, const char *d) {
    if (g_evlog) fprintf(g_evlog, "%llu,%d,%s,%s\n", (unsigned long long)now_ns(), uav, e, d ? d : "");
}
static uint64_t cpu_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* ----------------------------------------------------- MAVLink framing */
/* split a datagram into MAVLink v1/v2 frames; returns count, offsets/lengths in arrays */
static int mav_split(const uint8_t *b, size_t n, size_t *off, size_t *len, int max) {
    int k = 0;
    size_t i = 0;
    while (i < n && k < max) {
        size_t fl;
        if (b[i] == 0xFD && i + 10 <= n) fl = 12 + b[i + 1] + ((b[i + 2] & 1) ? 13 : 0);
        else if (b[i] == 0xFE && i + 6 <= n) fl = 8 + b[i + 1];
        else { off[k] = i; len[k++] = n - i; break; } /* not MAVLink: pass the rest through */
        if (i + fl > n) fl = n - i;
        off[k] = i;
        len[k++] = fl;
        i += fl;
    }
    return k;
}

/* --------------------------------------------------------------- MAVSIGN baseline */
static void mavsign_tag(uint8_t tag[6], const uint8_t *hdr7, const uint8_t *p, size_t n) {
    SHA256_CTX c;
    uint8_t h[32];
    SHA256_Init(&c);
    SHA256_Update(&c, g_psk, 32);
    SHA256_Update(&c, p, n);
    SHA256_Update(&c, hdr7, 7);
    SHA256_Final(h, &c);
    memcpy(tag, h, 6);
}
static uint64_t g_ms_last_tx;
static size_t mavsign_seal(const uint8_t *p, size_t n, uint8_t *out, uint8_t linkid) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    uint64_t ts = ((uint64_t)t.tv_sec - 1420070400ull) * 100000ull + (uint64_t)t.tv_nsec / 10000;
    if (ts <= g_ms_last_tx) ts = g_ms_last_tx + 1;
    g_ms_last_tx = ts;
    out[0] = 0x21;
    out[1] = linkid;
    for (int i = 0; i < 6; i++) out[2 + i] = (uint8_t)(ts >> (8 * (5 - i)));
    memcpy(out + 8, p, n);
    mavsign_tag(out + 8 + n, out + 1, p, n);
    return n + 14; /* 1 type + 13 (linkid, ts48, tag48) */
}
static int mavsign_open(const uint8_t *r, size_t n, uint64_t *last, size_t *plen) {
    if (n < 14) return -1;
    uint8_t tag[6];
    mavsign_tag(tag, r + 1, r + 8, n - 14);
    if (memcmp(tag, r + n - 6, 6)) return -2;
    uint64_t ts = 0;
    for (int i = 0; i < 6; i++) ts = ts << 8 | r[2 + i];
    if (ts <= *last) return -3; /* replay */
    *last = ts;
    *plen = n - 14;
    return 0;
}

/* ============================================================== UAV side */
typedef enum { H_IDLE, H_WAIT_M2, H_WAIT_ACK } hstate;
static struct {
    pqake_party *self, *gcs;
    pqake_session cur, prev, nxt;
    int have_cur, have_prev, epoch;
    uint64_t prev_until;
    hstate hs;
    int hs_resume, attempt;
    outmsg out;
    reasm in;
    uint64_t t_start, t_m1, t_m2, t_m3, rto_at, rto_cur, cpu0;
    int tries_m1, tries_m3;
    size_t b1, b2, b3;
    uint64_t tx0, rx0, ptx0, prx0;
    int nacks;
    pqake_ticket ticket;
    uint64_t next_rekey, next_start, last_hint_hs;
    int hs_done, hs_ok;
    double srtt_ms, rttvar_ms; /* RFC 6298 estimator (0 = no sample yet) */
    uint64_t t_built;           /* when the in-flight M1/R1 was built (its timestamp) */
    pqake_ticket ticket_inflight;
    int refreshes;
} U;

static void rtt_sample(double r) {
    if (U.srtt_ms <= 0) { U.srtt_ms = r; U.rttvar_ms = r / 2; }
    else {
        U.rttvar_ms = 0.75 * U.rttvar_ms + 0.25 * (U.srtt_ms > r ? U.srtt_ms - r : r - U.srtt_ms);
        U.srtt_ms = 0.875 * U.srtt_ms + 0.125 * r;
    }
}
static uint64_t rto_ns(int fixed_ms, size_t msg_len) {
    if (O.rto_fixed || U.srtt_ms <= 0) return (uint64_t)fixed_ms * 1000000ull + 2 * ser_ns(wire_bytes(msg_len));
    double r = U.srtt_ms + 4 * U.rttvar_ms;
    if (r < O.rto_min_ms) r = O.rto_min_ms;
    return (uint64_t)(r * 1e6);
}

static struct sockaddr_in g_link_peer, g_local_peer;
static int g_local_peer_known;
static int g_localfd = -1;
static uint64_t st_data_tx, st_data_rx, st_auth_fail, st_replay, st_drop_nosession, st_fwd_local, st_hs_discarded;

static void uav_log_hs(const char *result, int err) {
    if (!g_hslog) return;
    uint64_t c = cpu_ns() - U.cpu0;
    fprintf(g_hslog, "%d,%d,%s,%s,%s,%llu,%llu,%llu,%llu,%llu,%.4f,%.4f,%d,%d,%zu,%zu,%zu,%llu,%llu,%llu,%llu,%d,%s,%d,%llu,%d,%.2f\n",
            O.idx, U.attempt, U.hs_resume ? (g_resume_eph ? "resume-psk-kem" : "resume-psk") : "full", O.mode,
            O.suite, (unsigned long long)U.t_start, (unsigned long long)U.t_m1, (unsigned long long)U.t_m2,
            (unsigned long long)U.t_m3, (unsigned long long)now_ns(),
            U.t_m3 ? ms(U.t_m3 - U.t_start) : -1.0, strcmp(result, "ok") ? -1.0 : ms(now_ns() - U.t_start),
            U.tries_m1, U.tries_m3, U.b1, U.b2, U.b3, (unsigned long long)(g_link_tx_bytes - U.tx0),
            (unsigned long long)(g_link_rx_bytes - U.rx0), (unsigned long long)(g_link_tx_pkts - U.ptx0),
            (unsigned long long)(g_link_rx_pkts - U.prx0), U.nacks, result, err, (unsigned long long)c, U.refreshes,
            U.srtt_ms);
}

/* Build and send a fresh M1 (or R1). Retransmissions resend the same bytes while the message is
   younger than half the receiver's freshness window; after that a new M1/R1 (fresh nonce, timestamp
   and ephemeral key) is built, so lossy links do not run into the GCS's stale-timestamp check. */
static int uav_send_first(void) {
    uint8_t m[PQAKE_MAX_MSG];
    size_t ml = sizeof m;
    int e;
    if (U.hs_resume) {
        pqake_session_init(&U.nxt, U.self, g_resume_eph ? PQAKE_FLAG_EPHEMERAL : 0);
        e = pqake_uav_build_r1(&U.nxt, &U.ticket_inflight, m, &ml);
    } else {
        pqake_session_init(&U.nxt, U.self, g_flags);
        e = pqake_uav_build_m1(&U.nxt, U.gcs->id, m, &ml);
    }
    if (e) return e;
    U.b1 = ml;
    U.t_built = now_ns();
    send_msg(&g_link_peer, &U.out, m, ml, 1);
    return 0;
}

static void uav_start_hs(int want_resume) {
    U.attempt++;
    U.t_start = now_ns();
    U.cpu0 = cpu_ns();
    U.tx0 = g_link_tx_bytes; U.rx0 = g_link_rx_bytes; U.ptx0 = g_link_tx_pkts; U.prx0 = g_link_rx_pkts;
    U.t_m2 = U.t_m3 = 0;
    U.tries_m1 = U.tries_m3 = 0;
    U.b2 = U.b3 = 0;
    U.nacks = 0;
    U.in.active = 0;
    U.hs_resume = want_resume && U.ticket.valid;
    U.refreshes = 0;
    if (U.hs_resume) {
        U.ticket_inflight = U.ticket;
        U.ticket.valid = 0; /* single use */
    }
    int e = uav_send_first();
    if (e) { uav_log_hs("build_fail", e); U.hs = H_IDLE; U.next_start = now_ns() + 1000000000ull; return; }
    U.t_m1 = now_ns();
    U.tries_m1 = 1;
    U.rto_cur = rto_ns(O.rto_ms, U.b1);
    U.rto_at = now_ns() + U.rto_cur;
    U.hs = H_WAIT_M2;
}

static void uav_hs_failed(const char *why, int err) {
    uav_log_hs(why, err);
    ev(O.idx, "hs_fail", why);
    pqake_session_wipe(&U.nxt);
    U.hs = H_IDLE;
    U.hs_done++;
    U.next_start = now_ns() + (uint64_t)(O.hs_gap_s * 1e9) + 200000000ull;
}

static void uav_on_message(const uint8_t *m, size_t n) {
    if (U.hs == H_WAIT_M2 && (m[0] == PQAKE_MSG_M2 || m[0] == PQAKE_MSG_R2)) {
        uint8_t m3[256];
        size_t l3 = sizeof m3;
        /* Process against a copy: an M2/R2 that does not verify (stale reply to a refreshed M1, or an
           injected message) is discarded and the handshake keeps waiting, instead of letting a single
           bad datagram abort it (the library itself fails closed and wipes the session). */
        static pqake_session tmp;
        tmp = U.nxt;
        int e = U.hs_resume ? pqake_uav_process_r2(&tmp, m, n, m3, &l3) : pqake_uav_process_m2(&tmp, m, n, m3, &l3);
        if (e) {
            pqake_session_wipe(&tmp);
            st_hs_discarded++;
            ev(O.idx, "m2_discarded", pqake_strerror(e));
            return;
        }
        U.nxt = tmp;
        pqake_session_wipe(&tmp);
        U.b2 = n;
        U.t_m2 = now_ns();
        if (U.tries_m1 == 1) rtt_sample((U.t_m2 - U.t_m1) / 1e6); /* Karn: only unambiguous samples */
        if (U.nxt.has_ticket) pqake_session_export_ticket(&U.nxt, &U.ticket);
        send_msg(&g_link_peer, &U.out, m3, l3, 1);
        U.b3 = l3;
        U.t_m3 = now_ns();
        U.tries_m3 = 1;
        U.rto_cur = rto_ns(O.ack_wait_ms, l3);
        U.rto_at = now_ns() + U.rto_cur;
        U.hs = H_WAIT_ACK;
    }
}

static void uav_on_ack(void) {
    if (U.hs != H_WAIT_ACK) return;
    if (U.tries_m3 == 1) rtt_sample((now_ns() - U.t_m3) / 1e6);
    if (U.have_cur) { U.prev = U.cur; U.have_prev = 1; U.prev_until = now_ns() + 3000000000ull; }
    U.cur = U.nxt;
    U.have_cur = 1;
    U.epoch++;
    uav_log_hs("ok", 0);
    ev(O.idx, "established", U.hs_resume ? "resume" : "full");
    U.hs = H_IDLE;
    U.hs_done++;
    U.hs_ok++;
    U.next_start = now_ns() + (uint64_t)(O.hs_gap_s * 1e9);
}

static void uav_timer(uint64_t now) {
    /* `now` may predate t_start (taken earlier in the loop iteration): compare without unsigned underflow */
    if (O.hs_deadline_s > 0 && U.hs != H_IDLE && now > U.t_start && now - U.t_start > (uint64_t)(O.hs_deadline_s * 1e9)) {
        uav_hs_failed("deadline", 0);
        return;
    }
    if (U.hs == H_WAIT_M2 && now >= U.rto_at) {
        if (U.tries_m1 >= O.max_tries) { uav_hs_failed("timeout_m2", 0); return; }
        if (now > U.t_built && now - U.t_built > (uint64_t)O.skew_ms * 500000ull) { /* > window/2 old */
            if (uav_send_first()) { uav_hs_failed("build_fail", 0); return; }
            U.refreshes++;
        } else {
            send_msg(&g_link_peer, &U.out, NULL, 0, 0); /* same bytes, same mseq */
        }
        U.tries_m1++;
        U.rto_cur *= 2;
        U.rto_at = now + U.rto_cur;
    } else if (U.hs == H_WAIT_ACK && now >= U.rto_at) {
        if (U.tries_m3 >= O.max_tries) { uav_hs_failed("timeout_ack", 0); return; }
        send_msg(&g_link_peer, &U.out, NULL, 0, 0);
        U.tries_m3++;
        U.rto_cur *= 2;
        U.rto_at = now + U.rto_cur;
    }
    if (O.frag && U.in.active && U.in.nack_at && now >= U.in.nack_at && U.in.have < U.in.total) {
        send_nack(&g_link_peer, &U.in);
        U.nacks++;
        U.in.nack_at = now + 2 * nack_wait_ns();
    }
}

static void uav_data_from_local(const uint8_t *b, size_t n) {
    uint8_t rec[MAXDG];
    uint64_t t_in = now_ns();
    if (g_kind == MODE_PLAIN) {
        rec[0] = 0x20;
        memcpy(rec + 1, b, n);
        link_send(&g_link_peer, rec, n + 1);
        st_data_tx++;
        if (g_pktlog) fprintf(g_pktlog, "%d,up,0,%llu,%llu,%llu,%zu,%zu,%016llx\n", O.idx, (unsigned long long)st_data_tx,
                              (unsigned long long)t_in, (unsigned long long)now_ns(), n, n + 1, h64(b, n));
        return;
    }
    if (g_kind == MODE_MAVSIGN) {
        size_t rl = mavsign_seal(b, n, rec, (uint8_t)O.idx);
        link_send(&g_link_peer, rec, rl);
        st_data_tx++;
        if (g_pktlog) fprintf(g_pktlog, "%d,up,0,%llu,%llu,%llu,%zu,%zu,%016llx\n", O.idx, (unsigned long long)g_ms_last_tx,
                              (unsigned long long)t_in, (unsigned long long)now_ns(), n, rl, h64(b, n));
        return;
    }
    if (!U.have_cur) { st_drop_nosession++; return; }
    size_t off[64], len[64];
    int k = O.record_frame ? mav_split(b, n, off, len, 64) : 1;
    if (!O.record_frame) { off[0] = 0; len[0] = n; }
    for (int i = 0; i < k; i++) {
        size_t rl = sizeof rec;
        if (pqake_seal(&U.cur, b + off[i], len[i], rec, &rl)) continue;
        link_send(&g_link_peer, rec, rl);
        st_data_tx++;
        if (g_pktlog) fprintf(g_pktlog, "%d,up,%d,%llu,%llu,%llu,%zu,%zu,%016llx\n", O.idx, U.epoch,
                              (unsigned long long)U.cur.tx_seq, (unsigned long long)t_in,
                              (unsigned long long)now_ns(), len[i], rl, h64(b + off[i], len[i]));
    }
}

static uint64_t g_ms_last_rx[MAX_PEERS];
static void uav_on_link(const uint8_t *p, size_t n) {
    uint64_t t_in = now_ns();
    uint8_t pt[MAXDG];
    size_t pl = 0;
    switch (p[0]) {
    case PQAKE_MSG_M2: case PQAKE_MSG_R2: uav_on_message(p, n); return;
    case 0x10:
        if (reasm_feed(&U.in, p, n, t_in)) uav_on_message(U.in.buf, U.in.len);
        return;
    case 0x11: /* NACK from GCS for our M1/M3 */
        if (O.frag && n >= 35 && U.out.valid && (uint16_t)(p[1] << 8 | p[2]) == U.out.mseq)
            send_frags(&g_link_peer, &U.out, p + 3);
        return;
    case 0x12: uav_on_ack(); return;
    case 0x13:
        if (n >= 2 && p[1] == 0xF1) ev(O.idx, "hint_ticket_rejected", "");
        if (n >= 2 && p[1] == 0xF1 && U.hs == H_WAIT_M2 && U.hs_resume) { /* fall back to full */
            uav_hs_failed("ticket_rejected", PQAKE_ERR_TICKET);
            uav_start_hs(0);
        }
        if (n >= 2 && p[1] == 0xF2 && U.hs == H_IDLE && t_in > U.last_hint_hs + 2000000000ull) {
            ev(O.idx, "hint_authfail", "rekey");
            U.last_hint_hs = t_in;
            uav_start_hs(g_ticket);
        }
        return;
    case 0x20:
        if (g_kind != MODE_PLAIN) return;
        pl = n - 1;
        memcpy(pt, p + 1, pl);
        break;
    case 0x21:
        if (g_kind != MODE_MAVSIGN) return;
        if (mavsign_open(p, n, &g_ms_last_rx[0], &pl)) { st_auth_fail++; return; }
        memcpy(pt, p + 8, pl);
        break;
    case PQAKE_MSG_DATA: {
        if (g_kind != MODE_PQ || !U.have_cur) return;
        int e = pqake_open(&U.cur, p, n, pt, &pl);
        if (e && U.have_prev && t_in < U.prev_until) e = pqake_open(&U.prev, p, n, pt, &pl);
        if (e == PQAKE_ERR_REPLAY) { st_replay++; return; }
        if (e) { st_auth_fail++; return; }
        break;
    }
    default: return;
    }
    st_data_rx++;
    if (g_local_peer_known && g_localfd >= 0) {
        sendto(g_localfd, pt, pl, 0, (struct sockaddr *)&g_local_peer, sizeof g_local_peer);
        st_fwd_local++;
    }
    if (g_pktlog) fprintf(g_pktlog, "%d,down,%d,%llu,%llu,%llu,%zu,%zu,%016llx\n", O.idx, U.epoch,
                          (unsigned long long)(p[0] == 4 ? ((uint64_t)p[1] << 56 | (uint64_t)p[2] << 48 | (uint64_t)p[3] << 40 |
                                                            (uint64_t)p[4] << 32 | (uint64_t)p[5] << 24 | (uint64_t)p[6] << 16 |
                                                            (uint64_t)p[7] << 8 | p[8]) : st_data_rx),
                          (unsigned long long)t_in, (unsigned long long)now_ns(), n, pl, h64(pt, pl));
}

static int run_uav(void) {
    char nm[64];
    snprintf(nm, sizeof nm, "uav%d.bin", O.idx);
    if (g_kind == MODE_PQ) {
        U.self = load_party(O.dir, nm);
        U.gcs = load_party(O.dir, "gcs.bin");
        if (!U.self || !U.gcs) return 1;
        add_peer_from(U.self, U.gcs);
    }
    if (O.local_bind[0]) g_localfd = udp_bind(O.local_bind);
    if (O.local_peer[0]) { parse_addr(O.local_peer, &g_local_peer); g_local_peer_known = 1; }
    if (join_ns()) return 1;
    g_linkfd = udp_bind(O.link_bind[0] ? O.link_bind : "0.0.0.0:0");
    parse_addr(O.link_peer, &g_link_peer);
    open_logs("uav");
    uint64_t t0 = now_ns();
    U.next_start = t0 + (uint64_t)(O.start_delay_s * 1e9);
    U.next_rekey = O.rekey_s > 0 ? U.next_start + (uint64_t)(O.rekey_s * 1e9) : 0;
    uint64_t mismatch_at = O.keymismatch_s > 0 ? t0 + (uint64_t)(O.keymismatch_s * 1e9) : 0;
    uint8_t buf[MAXDG];
    if (g_kind != MODE_PQ) U.have_cur = 1;
    while (!g_stop) {
        uint64_t now = now_ns();
        if (O.duration_s > 0 && now > t0 + (uint64_t)(O.duration_s * 1e9)) break;
        /* handshake scheduling */
        if (g_kind == MODE_PQ && U.hs == H_IDLE) {
            if (O.handshakes > 0) {
                if (U.hs_done >= O.handshakes + (O.hs_kind == 1 ? 1 : 0)) break;
                if (now >= U.next_start) uav_start_hs(O.hs_kind == 1 && U.hs_ok > 0);
            } else if (!U.have_cur && now >= U.next_start) {
                uav_start_hs(g_ticket);
            } else if (U.have_cur && U.next_rekey && now >= U.next_rekey) {
                uav_start_hs(g_ticket);
                U.next_rekey = now + (uint64_t)(O.rekey_s * 1e9);
            }
        }
        if (mismatch_at && now >= mismatch_at && U.have_cur) { /* fault injection */
            U.cur.k_u2g[0] ^= 0xA5;
            U.have_prev = 0;
            ev(O.idx, "inject_keymismatch", "");
            mismatch_at = 0;
        }
        uav_timer(now);
        /* poll */
        uint64_t dl = now + 20000000ull;
        if (U.hs != H_IDLE && U.rto_at < dl) dl = U.rto_at;
        if (U.in.nack_at && U.in.nack_at < dl) dl = U.in.nack_at;
        int to = dl > now ? (int)((dl - now) / 1000000ull) : 0;
        struct pollfd pf[2] = {{g_linkfd, POLLIN, 0}, {g_localfd, POLLIN, 0}};
        int np = g_localfd >= 0 ? 2 : 1;
        if (poll(pf, np, to) <= 0) continue;
        if (pf[0].revents & POLLIN) {
            for (;;) {
                ssize_t r = recv(g_linkfd, buf, sizeof buf, 0);
                if (r <= 0) break;
                g_link_rx_bytes += (uint64_t)r;
                g_link_rx_pkts++;
                uav_on_link(buf, (size_t)r);
            }
        }
        if (np == 2 && (pf[1].revents & POLLIN)) {
            for (;;) {
                struct sockaddr_in from;
                socklen_t fl = sizeof from;
                ssize_t r = recvfrom(g_localfd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
                if (r <= 0) break;
                if (!g_local_peer_known) { g_local_peer = from; g_local_peer_known = 1; }
                uav_data_from_local(buf, (size_t)r);
            }
        }
    }
    return 0;
}

/* ============================================================== GCS side */
typedef struct {
    struct sockaddr_in addr;
    int used, uav;
    pqake_session cur, prev, nxt;
    int have_cur, have_prev, nxt_active;
    uint64_t prev_until;
    uint8_t req_hash[32]; /* last M1/R1 handled (duplicate detection) */
    uint8_t m3_hash[32];
    outmsg out;
    reasm in;
    int consec_fail;
    uint64_t last_hint;
    uint64_t ms_last_rx;
    int appfd;
    struct sockaddr_in app;
    int app_known;
} gpeer;
static gpeer *GP;
static pqake_party *G;
static int *g_appfds;

static int uav_index_from_id(const uint8_t *id) { return atoi((const char *)id + 1); }
static gpeer *gpeer_for(const struct sockaddr_in *a) {
    for (int i = 0; i < MAX_PEERS; i++)
        if (GP[i].used && GP[i].addr.sin_addr.s_addr == a->sin_addr.s_addr && GP[i].addr.sin_port == a->sin_port)
            return &GP[i];
    for (int i = 0; i < MAX_PEERS; i++)
        if (!GP[i].used) {
            memset(&GP[i], 0, sizeof GP[i]);
            GP[i].used = 1;
            GP[i].addr = *a;
            GP[i].uav = O.idx_from_ip ? ((ntohl(a->sin_addr.s_addr) >> 8) & 0xFF) : -1;
            GP[i].appfd = -1;
            if (GP[i].uav >= 0 && GP[i].uav < O.n_uav && g_appfds) GP[i].appfd = g_appfds[GP[i].uav];
            return &GP[i];
        }
    return NULL;
}
static void gcs_bind_app(gpeer *p, int uav) {
    p->uav = uav;
    if (g_appfds && uav >= 0 && uav < O.n_uav) p->appfd = g_appfds[uav];
}
static void gcs_log(gpeer *p, const char *kind, const char *stage, uint64_t proc, const char *res, int err) {
    if (g_hslog)
        fprintf(g_hslog, "%d,%s,%s,%s,%llu,%s,%llu,%s,%d\n", p->uav, kind, O.mode, O.suite,
                (unsigned long long)now_ns(), stage, (unsigned long long)proc, res, err);
}
static void hint(gpeer *p, uint8_t code) {
    uint8_t h[2] = {0x13, code};
    link_send(&p->addr, h, 2);
}

static void gcs_on_message(gpeer *p, const uint8_t *m, size_t n) {
    uint8_t hsh[32];
    if (m[0] == PQAKE_MSG_M1 || m[0] == PQAKE_MSG_R1) {
        SHA256(m, n, hsh);
        if (p->nxt_active && !memcmp(hsh, p->req_hash, 32)) { /* duplicate request: resend cached reply */
            send_msg(&p->addr, &p->out, NULL, 0, 0);
            return;
        }
        uint8_t out[PQAKE_MAX_MSG];
        size_t ol = sizeof out;
        pqake_session_init(&p->nxt, G, 0);
        uint64_t t0 = now_ns();
        int e = m[0] == PQAKE_MSG_M1 ? pqake_gcs_process_m1(&p->nxt, m, n, out, &ol)
                                     : pqake_gcs_process_r1(&p->nxt, m, n, out, &ol);
        uint64_t dt = now_ns() - t0;
        const char *kind = m[0] == PQAKE_MSG_M1 ? "full" : "resume";
        if (e) {
            gcs_log(p, kind, "req", dt, "reject", e);
            p->nxt_active = 0;
            if (e == PQAKE_ERR_TICKET) hint(p, 0xF1);
            return;
        }
        if (p->uav < 0) gcs_bind_app(p, uav_index_from_id(p->nxt.peer_id));
        memcpy(p->req_hash, hsh, 32);
        p->nxt_active = 1;
        gcs_log(p, kind, "req", dt, "ok", 0);
        send_msg(&p->addr, &p->out, out, ol, 1);
    } else if (m[0] == PQAKE_MSG_M3) {
        SHA256(m, n, hsh);
        if (!p->nxt_active) {
            if (p->have_cur && !memcmp(hsh, p->m3_hash, 32)) { uint8_t a = 0x12; link_send(&p->addr, &a, 1); }
            return;
        }
        uint64_t t0 = now_ns();
        static pqake_session tmp; /* as on the UAV: a bad M3 must not kill the pending handshake */
        tmp = p->nxt;
        int e = pqake_gcs_process_m3(&tmp, m, n);
        uint64_t dt = now_ns() - t0;
        const char *kind = p->nxt.resumption ? "resume" : "full";
        if (e) { pqake_session_wipe(&tmp); gcs_log(p, kind, "m3", dt, "reject", e); st_hs_discarded++; return; }
        p->nxt = tmp;
        pqake_session_wipe(&tmp);
        if (p->have_cur) { p->prev = p->cur; p->have_prev = 1; p->prev_until = now_ns() + 3000000000ull; }
        p->cur = p->nxt;
        p->have_cur = 1;
        p->nxt_active = 0;
        p->consec_fail = 0;
        memcpy(p->m3_hash, hsh, 32);
        gcs_log(p, kind, "m3", dt, "ok", 0);
        uint8_t a = 0x12;
        link_send(&p->addr, &a, 1);
    }
}

static void gcs_on_link(const struct sockaddr_in *from, const uint8_t *b, size_t n) {
    gpeer *p = gpeer_for(from);
    if (!p) return;
    uint64_t t_in = now_ns();
    uint8_t pt[MAXDG];
    size_t pl = 0;
    uint64_t seq = 0;
    switch (b[0]) {
    case PQAKE_MSG_M1: case PQAKE_MSG_R1: case PQAKE_MSG_M3:
        if (g_kind == MODE_PQ) gcs_on_message(p, b, n);
        return;
    case 0x10:
        if (g_kind == MODE_PQ && reasm_feed(&p->in, b, n, t_in)) gcs_on_message(p, p->in.buf, p->in.len);
        return;
    case 0x11:
        if (O.frag && n >= 35 && p->out.valid && (uint16_t)(b[1] << 8 | b[2]) == p->out.mseq)
            send_frags(&p->addr, &p->out, b + 3);
        return;
    case 0x20:
        if (g_kind != MODE_PLAIN) return;
        pl = n - 1;
        memcpy(pt, b + 1, pl);
        seq = ++st_data_rx;
        break;
    case 0x21:
        if (g_kind != MODE_MAVSIGN) return;
        if (mavsign_open(b, n, &p->ms_last_rx, &pl)) { st_auth_fail++; return; }
        memcpy(pt, b + 8, pl);
        seq = p->ms_last_rx;
        break;
    case PQAKE_MSG_DATA: {
        if (g_kind != MODE_PQ || !p->have_cur) { st_drop_nosession++; return; }
        int e = pqake_open(&p->cur, b, n, pt, &pl);
        if (e && p->have_prev && t_in < p->prev_until) e = pqake_open(&p->prev, b, n, pt, &pl);
        if (e == PQAKE_ERR_REPLAY) { st_replay++; return; }
        if (e) {
            st_auth_fail++;
            if (++p->consec_fail >= 20 && t_in > p->last_hint + 1000000000ull) {
                hint(p, 0xF2);
                p->last_hint = t_in;
                ev(p->uav, "authfail_hint", "");
            }
            return;
        }
        p->consec_fail = 0;
        for (int i = 1; i <= 8; i++) seq = seq << 8 | b[i];
        break;
    }
    default: return;
    }
    if (b[0] != 0x20) st_data_rx++;
    if (p->appfd >= 0 && p->app_known) {
        sendto(p->appfd, pt, pl, 0, (struct sockaddr *)&p->app, sizeof p->app);
        st_fwd_local++;
    } else if (p->appfd >= 0) {
        /* app address not yet learned: send to the conventional app port base + idx on localhost */
        struct sockaddr_in a = {.sin_family = AF_INET};
        a.sin_addr.s_addr = htonl(0x7f000001);
        a.sin_port = htons((uint16_t)(O.local_base + 100 + p->uav));
        sendto(p->appfd, pt, pl, 0, (struct sockaddr *)&a, sizeof a);
        st_fwd_local++;
    }
    if (g_pktlog) fprintf(g_pktlog, "%d,up,%d,%llu,%llu,%llu,%zu,%zu,%016llx\n", p->uav, 0, (unsigned long long)seq,
                          (unsigned long long)t_in, (unsigned long long)now_ns(), n, pl, h64(pt, pl));
}

static void gcs_from_app(int uav, const struct sockaddr_in *from, const uint8_t *b, size_t n) {
    gpeer *p = NULL;
    for (int i = 0; i < MAX_PEERS; i++)
        if (GP[i].used && GP[i].uav == uav) { p = &GP[i]; break; }
    if (!p) return;
    p->app = *from;
    p->app_known = 1;
    uint8_t rec[MAXDG];
    uint64_t t_in = now_ns();
    size_t off[64], len[64];
    int k = O.record_frame ? mav_split(b, n, off, len, 64) : 1;
    if (!O.record_frame) { off[0] = 0; len[0] = n; }
    for (int i = 0; i < k; i++) {
        size_t rl = sizeof rec;
        uint64_t seq;
        if (g_kind == MODE_PLAIN) { rec[0] = 0x20; memcpy(rec + 1, b + off[i], len[i]); rl = len[i] + 1; seq = ++st_data_tx; }
        else if (g_kind == MODE_MAVSIGN) { rl = mavsign_seal(b + off[i], len[i], rec, 0); seq = g_ms_last_tx; }
        else {
            if (!p->have_cur || pqake_seal(&p->cur, b + off[i], len[i], rec, &rl)) { st_drop_nosession++; continue; }
            seq = p->cur.tx_seq;
        }
        link_send(&p->addr, rec, rl);
        if (g_kind != MODE_PLAIN) st_data_tx++;
        if (g_pktlog) fprintf(g_pktlog, "%d,down,0,%llu,%llu,%llu,%zu,%zu,%016llx\n", uav, (unsigned long long)seq,
                              (unsigned long long)t_in, (unsigned long long)now_ns(), len[i], rl, h64(b + off[i], len[i]));
    }
}

static int run_gcs(void) {
    GP = calloc(MAX_PEERS, sizeof *GP);
    if (g_kind == MODE_PQ) {
        G = load_party(O.dir, "gcs.bin");
        if (!G) return 1;
        for (int i = 0; i < O.n_uav; i++) {
            char nm[64];
            snprintf(nm, sizeof nm, "uav%d.bin", i);
            pqake_party *u = load_party(O.dir, nm);
            if (!u) return 1;
            add_peer_from(G, u);
            free(u);
        }
        if (O.require_eph) G->require_flags = PQAKE_FLAG_EPHEMERAL;
    }
    if (O.local_base > 0) {
        g_appfds = calloc((size_t)O.n_uav, sizeof(int));
        for (int i = 0; i < O.n_uav; i++) {
            char spec[64];
            snprintf(spec, sizeof spec, "127.0.0.1:%d", O.local_base + i);
            g_appfds[i] = udp_bind(spec);
        }
    }
    if (join_ns()) return 1;
    g_linkfd = udp_bind(O.link_bind);
    open_logs("gcs");
    int nf = 1 + (g_appfds ? O.n_uav : 0);
    struct pollfd *pf = calloc((size_t)nf, sizeof *pf);
    pf[0].fd = g_linkfd;
    pf[0].events = POLLIN;
    for (int i = 1; i < nf; i++) { pf[i].fd = g_appfds[i - 1]; pf[i].events = POLLIN; }
    uint8_t buf[MAXDG];
    uint64_t t0 = now_ns();
    while (!g_stop) {
        uint64_t now = now_ns();
        if (O.duration_s > 0 && now > t0 + (uint64_t)(O.duration_s * 1e9)) break;
        if (O.frag)
            for (int i = 0; i < MAX_PEERS; i++)
                if (GP[i].used && GP[i].in.active && GP[i].in.nack_at && now >= GP[i].in.nack_at &&
                    GP[i].in.have < GP[i].in.total) {
                    send_nack(&GP[i].addr, &GP[i].in);
                    GP[i].in.nack_at = now + 2 * nack_wait_ns();
                }
        if (poll(pf, (nfds_t)nf, 10) <= 0) continue;
        if (pf[0].revents & POLLIN)
            for (;;) {
                struct sockaddr_in from;
                socklen_t fl = sizeof from;
                ssize_t r = recvfrom(g_linkfd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
                if (r <= 0) break;
                g_link_rx_bytes += (uint64_t)r;
                g_link_rx_pkts++;
                gcs_on_link(&from, buf, (size_t)r);
            }
        for (int i = 1; i < nf; i++)
            if (pf[i].revents & POLLIN)
                for (;;) {
                    struct sockaddr_in from;
                    socklen_t fl = sizeof from;
                    ssize_t r = recvfrom(pf[i].fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
                    if (r <= 0) break;
                    gcs_from_app(i - 1, &from, buf, (size_t)r);
                }
    }
    return 0;
}

/* ================================================================== main */
static void write_stats(const char *role) {
    if (!O.log) return;
    char fn[600];
    snprintf(fn, sizeof fn, "%s_stats.csv", O.log);
    FILE *f = fopen(fn, "w");
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    fprintf(f, "role,idx,mode,suite,utime_s,stime_s,maxrss_kb,link_tx_bytes,link_rx_bytes,link_tx_pkts,link_rx_pkts,"
               "data_tx,data_rx,auth_fail,replay_rejected,drop_nosession,fwd_local,hs_done,hs_ok,hs_discarded\n");
    fprintf(f, "%s,%d,%s,%s,%.6f,%.6f,%ld,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%d,%d,%llu\n", role, O.idx,
            O.mode, O.suite, ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6,
            ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6, ru.ru_maxrss, (unsigned long long)g_link_tx_bytes,
            (unsigned long long)g_link_rx_bytes, (unsigned long long)g_link_tx_pkts,
            (unsigned long long)g_link_rx_pkts, (unsigned long long)st_data_tx, (unsigned long long)st_data_rx,
            (unsigned long long)st_auth_fail, (unsigned long long)st_replay, (unsigned long long)st_drop_nosession,
            (unsigned long long)st_fwd_local, U.hs_done, U.hs_ok, (unsigned long long)st_hs_discarded);
    fclose(f);
}

static void usage(void) {
    fprintf(stderr, "usage: pqlink provision <dir> <suite> <n> [kem_only] | pqlink uav|gcs --dir D --suite S --mode M ...\n");
    exit(2);
}

int main(int argc, char **argv) {
    if (pqake_init()) return 1;
    if (argc < 2) usage();
    if (!strcmp(argv[1], "provision")) {
        if (argc < 5) usage();
        return cmd_provision(argv[2], argv[3], atoi(argv[4]), argc > 5 ? atoi(argv[5]) : 0);
    }
    const char *role = argv[1];
    for (int i = 2; i < argc; i++) {
        const char *k = argv[i], *v = i + 1 < argc ? argv[i + 1] : "";
#define S(name, dst) if (!strcmp(k, name)) { dst = v; i++; continue; }
#define C(name, dst) if (!strcmp(k, name)) { snprintf(dst, sizeof dst, "%s", v); i++; continue; }
#define I(name, dst) if (!strcmp(k, name)) { dst = atoi(v); i++; continue; }
#define D(name, dst) if (!strcmp(k, name)) { dst = atof(v); i++; continue; }
        S("--dir", O.dir) S("--suite", O.suite) S("--mode", O.mode) S("--log", O.log)
        S("--userns", O.userns) S("--netns", O.netns)
        I("--idx", O.idx) I("--n-uav", O.n_uav) I("--local-base", O.local_base) I("--frag", O.frag)
        I("--rto-ms", O.rto_ms) I("--rto-min-ms", O.rto_min_ms) I("--rto-fixed", O.rto_fixed) I("--max-tries", O.max_tries) I("--nack-ms", O.nack_ms)
        I("--ack-wait-ms", O.ack_wait_ms) I("--record-frame", O.record_frame) I("--handshakes", O.handshakes)
        I("--hs-kind", O.hs_kind) I("--pktlog", O.pktlog) I("--skew-ms", O.skew_ms) I("--link-kbps", O.link_kbps)
        I("--idx-from-ip", O.idx_from_ip) I("--require-eph", O.require_eph)
        D("--rekey-s", O.rekey_s) D("--duration-s", O.duration_s) D("--keymismatch-s", O.keymismatch_s)
        D("--hs-gap-s", O.hs_gap_s) D("--hs-deadline-s", O.hs_deadline_s) D("--start-delay-s", O.start_delay_s)
        C("--local-bind", O.local_bind) C("--local-peer", O.local_peer) C("--link-bind", O.link_bind)
        C("--link-peer", O.link_peer)
        fprintf(stderr, "unknown option %s\n", k);
        usage();
    }
    if (!O.mode || parse_mode(O.mode)) { fprintf(stderr, "bad --mode\n"); return 2; }
    if (!O.suite) O.suite = "K512-F512-ASCON";
    if (g_kind == MODE_MAVSIGN) {
        char fn[512];
        path(fn, sizeof fn, O.dir, "mavsign.key");
        FILE *f = fopen(fn, "rb");
        if (!f || fread(g_psk, 1, 32, f) != 32) { fprintf(stderr, "no mavsign.key\n"); return 1; }
        fclose(f);
    }
    if (g_kind == MODE_PQ && O.frag > 0 && O.frag < 32) O.frag = 32;
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    int rc;
    if (!strcmp(role, "uav")) rc = run_uav();
    else if (!strcmp(role, "gcs")) rc = run_gcs();
    else usage();
    write_stats(role);
    if (g_hslog) fclose(g_hslog);
    if (g_pktlog) fclose(g_pktlog);
    if (g_evlog) fclose(g_evlog);
    return rc;
}
