/* bench2.c — E1 crypto + handshake computation benchmark over every suite x mode (v2 protocol).
 *
 * Usage: pqake_bench2 <outdir> <platform-tag> [iterations=1000] [suite-substring]
 *
 * Modes (UAV flags; GCS uses default policy):
 *   sig-full sig-cached sig-eph sig-eph-cached          Falcon/ML-DSA signed handshake (v1 certs)
 *   kem-full kem-cached kem-eph kem-eph-cached          KEM-authenticated (v2 KEM-only certs)
 *   kem-cached+tk                                        kem-cached that also issues a ticket
 *   res-psk res-pskkem                                   ticket resumption (PSK / PSK+ML-KEM)
 *
 * Outputs:
 *   <outdir>/b2_primitives_<tag>.csv   one row per distinct primitive (KEM/SIG/SYM), not per suite
 *   <outdir>/b2_handshake_<tag>.csv    summary per suite x mode x metric
 *   <outdir>/b2_raw_<tag>.csv          per-handshake raw samples (uav_ns, gcs_ns) for significance tests
 *   <outdir>/b2_memory_<tag>.csv       stack peaks, state sizes, storage
 *   <outdir>/b2_ops_<tag>.csv          primitive-op counts per party per handshake
 *   <outdir>/b2_record_<tag>.csv       AEAD record seal+open per payload size (distinct symmetric suites)
 */
#define _GNU_SOURCE
#include "pqake.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

typedef struct { double mean, sd, median, p95, ci95, min, max; } stats;
static int dcmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}
static stats summarize(const double *in, int n) {
    static double v[20000];
    memcpy(v, in, n * sizeof *v);
    stats s = {0};
    double sum = 0, sq = 0;
    for (int i = 0; i < n; i++) sum += v[i];
    s.mean = sum / n;
    for (int i = 0; i < n; i++) sq += (v[i] - s.mean) * (v[i] - s.mean);
    s.sd = n > 1 ? sqrt(sq / (n - 1)) : 0;
    s.ci95 = 1.96 * s.sd / sqrt(n);
    qsort(v, n, sizeof *v, dcmp);
    s.median = v[n / 2];
    s.p95 = v[(int)(0.95 * (n - 1))];
    s.min = v[0];
    s.max = v[n - 1];
    return s;
}

static const uint8_t ID_U[8] = "UAV-0001", ID_G[8] = "GCS-0001";
typedef struct { pqake_ta ta; pqake_party *u, *g; } world;
static uint64_t rt_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000000ull + (uint64_t)t.tv_nsec / 1000;
}
static void world_setup(world *w, const pqake_suite *s, int kem_only) {
    w->u = calloc(1, sizeof(pqake_party));
    w->g = calloc(1, sizeof(pqake_party));
    pqake_ta_init(&w->ta, s);
    uint64_t now = rt_us();
    pqake_party_register_ex(w->u, &w->ta, 'U', ID_U, 86400ull * 1000000, now, kem_only);
    pqake_party_register_ex(w->g, &w->ta, 'G', ID_G, 86400ull * 1000000, now, kem_only);
    pqake_party_add_peer(w->u, w->g);
    pqake_party_add_peer(w->g, w->u);
    w->u->skew_us = w->g->skew_us = 60ull * 1000000;
}
static void world_free(world *w) { free(w->u); free(w->g); }

#define STK (1 << 20)
typedef struct { void (*fn)(void *); void *arg; } job;
static void *trampoline(void *a) { job *j = a; j->fn(j->arg); return NULL; }
static size_t run_painted(void (*fn)(void *), void *arg) {
    uint8_t *stk = aligned_alloc(4096, STK);
    memset(stk, 0xA5, STK);
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstack(&at, stk, STK);
    pthread_t th;
    job j = {fn, arg};
    pthread_create(&th, &at, trampoline, &j);
    pthread_join(th, NULL);
    size_t i = 0;
    while (i < STK && stk[i] == 0xA5) i++;
    free(stk);
    pthread_attr_destroy(&at);
    return STK - i;
}

static uint8_t M1[PQAKE_MAX_MSG], M2[PQAKE_MAX_MSG], M3[PQAKE_MAX_MSG];
static size_t L1, L2, L3;
static pqake_session SU, SG;
static pqake_ticket TK;
static int RES, RC;
static void noop(void *a) { (void)a; }
static void step1(void *a) {
    (void)a; L1 = PQAKE_MAX_MSG;
    RC |= RES ? pqake_uav_build_r1(&SU, &TK, M1, &L1) : pqake_uav_build_m1(&SU, ID_G, M1, &L1);
}
static void step2(void *a) {
    (void)a; L2 = PQAKE_MAX_MSG;
    RC |= RES ? pqake_gcs_process_r1(&SG, M1, L1, M2, &L2) : pqake_gcs_process_m1(&SG, M1, L1, M2, &L2);
}
static void step3(void *a) {
    (void)a; L3 = PQAKE_MAX_MSG;
    RC |= RES ? pqake_uav_process_r2(&SU, M2, L2, M3, &L3) : pqake_uav_process_m2(&SU, M2, L2, M3, &L3);
}
static void step4(void *a) { (void)a; RC |= pqake_gcs_process_m3(&SG, M3, L3); }

static FILE *openf(const char *dir, const char *base, const char *tag, const char *hdr) {
    char p[512];
    snprintf(p, sizeof p, "%s/%s_%s.csv", dir, base, tag);
    FILE *f = fopen(p, "w");
    if (!f) { perror(p); exit(1); }
    fprintf(f, "%s\n", hdr);
    return f;
}

#define MAXN 20000
static double T[MAXN], C[MAXN];
static FILE *fp;
static void emitp(const char *kind, const char *alg, const char *op, int n) {
    stats t = summarize(T, n), c = summarize(C, n);
    fprintf(fp, "%s,%s,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.0f,%.0f\n", kind, alg, op, n, t.mean, t.sd,
            t.median, t.p95, t.ci95, t.min, t.max, c.mean, c.median);
}
#define MEASURE(kind, alg, op, n, stmt)                                                              \
    do {                                                                                             \
        for (int i_ = 0; i_ < ((n) < 50 ? (n) : 50); i_++) { stmt; }                                 \
        for (int i_ = 0; i_ < (n); i_++) {                                                           \
            uint64_t t0_ = pqake_now_ns(), c0_ = pqake_rdtsc();                                      \
            stmt;                                                                                    \
            C[i_] = (double)(pqake_rdtsc() - c0_); T[i_] = (pqake_now_ns() - t0_) / 1e3;             \
        }                                                                                            \
        emitp(kind, alg, op, n);                                                                     \
    } while (0)

static int seen(const char **list, int *n, const char *name) {
    for (int i = 0; i < *n; i++) if (!strcmp(list[i], name)) return 1;
    list[(*n)++] = name;
    return 0;
}

typedef struct { const char *name; uint8_t flags; int kem_world; int resume; } mode_t_;
static const mode_t_ MODES[] = {
    {"sig-full", 0, 0, 0},
    {"sig-cached", PQAKE_FLAG_CACHED_CERT, 0, 0},
    {"sig-eph", PQAKE_FLAG_EPHEMERAL, 0, 0},
    {"sig-eph-cached", PQAKE_FLAG_EPHEMERAL | PQAKE_FLAG_CACHED_CERT, 0, 0},
    {"kem-full", PQAKE_FLAG_KEMAUTH, 1, 0},
    {"kem-cached", PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_CACHED_CERT, 1, 0},
    {"kem-eph", PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_EPHEMERAL, 1, 0},
    {"kem-eph-cached", PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_EPHEMERAL | PQAKE_FLAG_CACHED_CERT, 1, 0},
    {"kem-cached+tk", PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_CACHED_CERT | PQAKE_FLAG_TICKET, 1, 0},
    {"res-psk", 0, 1, 1},
    {"res-pskkem", PQAKE_FLAG_EPHEMERAL, 1, 1},
};
#define NMODES (int)(sizeof MODES / sizeof *MODES)

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s outdir tag [iters] [suite-substr]\n", argv[0]); return 1; }
    const char *dir = argv[1], *tag = argv[2];
    int N = argc > 3 ? atoi(argv[3]) : 1000;
    const char *filt = argc > 4 ? argv[4] : NULL;
    if (N > MAXN) N = MAXN;
    if (pqake_init()) return 1;
    {
        volatile uint64_t x = 0; uint64_t t_end = pqake_now_ns() + 2000000000ull;
        while (pqake_now_ns() < t_end) for (int i = 0; i < 100000; i++) x += i;
    }
    fp = openf(dir, "b2_primitives", tag, "kind,alg,op,n,mean_us,sd_us,median_us,p95_us,ci95_us,min_us,max_us,mean_cycles,median_cycles");
    FILE *fh = openf(dir, "b2_handshake", tag, "suite,kem,sig,sym,mode,metric,n,mean_us,sd_us,median_us,p95_us,ci95_us,min_us,max_us,mean_cycles,median_cycles,failures");
    FILE *fr = openf(dir, "b2_raw", tag, "suite,mode,i,uav_ns,gcs_ns");
    FILE *fm = openf(dir, "b2_memory", tag, "suite,mode,metric,bytes");
    FILE *fo = openf(dir, "b2_ops", tag, "suite,mode,party,op,count,bytes,mean_ns");
    FILE *ft = openf(dir, "b2_record", tag, "sym,payload_bytes,record_bytes,n,mean_us,sd_us,median_us,p95_us,ci95_us,min_us,max_us,mean_cycles,median_cycles");

    const char *seen_k[16], *seen_s[16], *seen_y[4];
    int nk = 0, ns = 0, ny = 0;
    static double tb[4][MAXN], cb[4][MAXN], tu[MAXN], tg[MAXN], tt[MAXN], cu[MAXN], cg[MAXN], ct[MAXN];

    for (size_t si = 0; si < pqake_suite_count(); si++) {
        const pqake_suite *s = pqake_suite_at(si);
        if (filt && !strstr(s->name, filt)) continue;
        fprintf(stderr, "[%s] %s\n", tag, s->name);
        const pqake_kem *k = s->kem;
        const pqake_sig *g = s->sig;
        uint8_t pk[PQAKE_MAX_PK], sk[PQAKE_MAX_SK], ctb[PQAKE_MAX_CT], ss[64], sig[PQAKE_MAX_SIG], msg[1500];
        size_t sl = 0;
        memset(msg, 7, sizeof msg);

        /* ------------------------------------------------ primitives (once per algorithm) */
        if (!seen(seen_k, &nk, k->name)) {
            MEASURE("kem", k->name, "keygen", N, k->keypair(k, pk, sk));
            MEASURE("kem", k->name, "encaps", N, k->encaps(k, ctb, ss, pk));
            MEASURE("kem", k->name, "decaps", N, k->decaps(k, ss, ctb, sk));
        }
        if (!seen(seen_s, &ns, g->name)) {
            int nkg = strstr(g->name, "Falcon") ? (N > 200 ? 200 : N) : N;
            MEASURE("sig", g->name, "keygen", nkg, g->keypair(g, pk, sk));
            double sum = 0;
            MEASURE("sig", g->name, "sign_1KiB", N, (sl = 0, g->sign(g, sig, &sl, msg, 1024, sk), sum += sl));
            MEASURE("sig", g->name, "verify_1KiB", N, g->verify(g, msg, 1024, sig, sl, pk));
            fprintf(fm, "-,-,%s_sig_avg_bytes,%.1f\n", g->name, sum / (N + (N < 50 ? N : 50)));
        }
        if (!seen(seen_y, &ny, s->sym->name)) {
            uint8_t out64[64], kb[16] = {0}, nb[16] = {0}, cbuf[2048];
            size_t cl;
            MEASURE("sym", s->sym->name, "kdf_160B", N, s->sym->kdf64(out64, msg, 160));
            MEASURE("sym", s->sym->name, "hash_1500B", N, s->sym->hash32(out64, msg, 1500));
            MEASURE("sym", s->sym->name, "aead_enc_64B", N, s->sym->aead_enc(cbuf, &cl, msg, 64, msg, 18, nb, kb));
        }

        world W[2];
        world_setup(&W[0], s, 0);
        world_setup(&W[1], s, 1);
        fprintf(fm, "%s,-,cert_v1,%zu\n%s,-,cert_v2_kemonly,%zu\n", s->name, W[0].u->cert_len, s->name, W[1].u->cert_len);
        fprintf(fm, "%s,-,uav_secret_storage_v1,%zu\n%s,-,uav_secret_storage_v2,%zu\n", s->name,
                k->sk_len + g->sk_len, s->name, k->sk_len);

        for (int m = 0; m < NMODES; m++) {
            const mode_t_ *md = &MODES[m];
            world *w = &W[md->kem_world];
            pqake_oplog aU, aG;
            pqake_oplog_reset(&aU);
            pqake_oplog_reset(&aG);
            int fails = 0;
            RES = md->resume;
            if (RES) { /* bootstrap a ticket with a kem-cached+tk full handshake */
                pqake_session_init(&SU, w->u, PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_CACHED_CERT | PQAKE_FLAG_TICKET);
                pqake_session_init(&SG, w->g, 0);
                RES = 0; RC = 0;
                step1(NULL); step2(NULL); step3(NULL); step4(NULL);
                if (RC || pqake_session_export_ticket(&SU, &TK)) { fprintf(stderr, "ticket bootstrap failed\n"); exit(1); }
                RES = 1;
            }
            size_t l1 = 0, l2 = 0, l3 = 0;
            for (int i = 0; i < N; i++) {
                pqake_session_init(&SU, w->u, md->flags);
                pqake_session_init(&SG, w->g, 0);
                RC = 0;
                void (*steps[4])(void *) = {step1, step2, step3, step4};
                for (int st = 0; st < 4; st++) {
                    uint64_t a = pqake_now_ns(), b = pqake_rdtsc();
                    steps[st](NULL);
                    cb[st][i] = (double)(pqake_rdtsc() - b);
                    tb[st][i] = (pqake_now_ns() - a) / 1e3;
                }
                if (RC) fails++;
                if (RES && pqake_session_export_ticket(&SU, &TK)) { fprintf(stderr, "ticket rotate failed\n"); exit(1); }
                tu[i] = tb[0][i] + tb[2][i];
                tg[i] = tb[1][i] + tb[3][i];
                tt[i] = tu[i] + tg[i];
                cu[i] = cb[0][i] + cb[2][i];
                cg[i] = cb[1][i] + cb[3][i];
                ct[i] = cu[i] + cg[i];
                fprintf(fr, "%s,%s,%d,%.0f,%.0f\n", s->name, md->name, i, tu[i] * 1e3, tg[i] * 1e3);
                for (int o = 0; o < OP__COUNT; o++) {
                    aU.count[o] += SU.log.count[o]; aU.ns[o] += SU.log.ns[o]; aU.bytes[o] += SU.log.bytes[o];
                    aG.count[o] += SG.log.count[o]; aG.ns[o] += SG.log.ns[o]; aG.bytes[o] += SG.log.bytes[o];
                }
                l1 = L1; l2 = L2; l3 = L3;
            }
            if (fails) fprintf(stderr, "  !! %d failures in %s/%s\n", fails, s->name, md->name);
            const char *sn[4] = {"step1_uav", "step2_gcs", "step3_uav", "step4_gcs"};
            double *tv[7] = {tb[0], tb[1], tb[2], tb[3], tu, tg, tt}, *cv[7] = {cb[0], cb[1], cb[2], cb[3], cu, cg, ct};
            const char *pn[7] = {sn[0], sn[1], sn[2], sn[3], "uav_compute", "gcs_compute", "total_compute"};
            for (int q = 0; q < 7; q++) {
                stats a = summarize(tv[q], N), c = summarize(cv[q], N);
                fprintf(fh, "%s,%s,%s,%s,%s,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.0f,%.0f,%d\n", s->name, k->name,
                        g->name, s->sym->name, md->name, pn[q], N, a.mean, a.sd, a.median, a.p95, a.ci95, a.min,
                        a.max, c.mean, c.median, fails);
            }
            size_t lb[4] = {l1, l2, l3, l1 + l2 + l3};
            const char *bn[4] = {"bytes_m1", "bytes_m2", "bytes_m3", "bytes_total"};
            for (int q = 0; q < 4; q++)
                fprintf(fh, "%s,%s,%s,%s,%s,%s,1,%zu,0,%zu,%zu,0,%zu,%zu,0,0,%d\n", s->name, k->name, g->name,
                        s->sym->name, md->name, bn[q], lb[q], lb[q], lb[q], lb[q], lb[q], fails);
            for (int o = 0; o < OP__COUNT; o++) {
                if (aU.count[o]) fprintf(fo, "%s,%s,uav,%s,%.2f,%.1f,%.1f\n", s->name, md->name, pqake_op_name(o),
                                         (double)aU.count[o] / N, (double)aU.bytes[o] / N, (double)aU.ns[o] / N);
                if (aG.count[o]) fprintf(fo, "%s,%s,gcs,%s,%.2f,%.1f,%.1f\n", s->name, md->name, pqake_op_name(o),
                                         (double)aG.count[o] / N, (double)aG.bytes[o] / N, (double)aG.ns[o] / N);
            }
            /* stack high-water mark per party (one painted run of each step) */
            pqake_session_init(&SU, w->u, md->flags);
            pqake_session_init(&SG, w->g, 0);
            RC = 0;
            size_t base = run_painted(noop, NULL);
            size_t s1 = run_painted(step1, NULL) - base, s2 = run_painted(step2, NULL) - base;
            size_t s3 = run_painted(step3, NULL) - base, s4 = run_painted(step4, NULL) - base;
            if (RES) pqake_session_export_ticket(&SU, &TK);
            fprintf(fm, "%s,%s,uav_stack_peak,%zu\n", s->name, md->name, s1 > s3 ? s1 : s3);
            fprintf(fm, "%s,%s,gcs_stack_peak,%zu\n", s->name, md->name, s2 > s4 ? s2 : s4);
        }
        RES = 0;
        /* record layer, once per symmetric suite */
        static const char *rec_seen[4];
        static int nrec = 0;
        if (!seen(rec_seen, &nrec, s->sym->name)) {
            pqake_session_init(&SU, W[1].u, PQAKE_FLAG_KEMAUTH);
            pqake_session_init(&SG, W[1].g, 0);
            RC = 0;
            step1(NULL); step2(NULL); step3(NULL); step4(NULL);
            size_t sizes[] = {17, 36, 64, 128, 255, 512, 1024};
            for (size_t z = 0; z < sizeof sizes / sizeof *sizes; z++) {
                uint8_t pt[1100], rec[1200], dec[1200];
                size_t rl = 0, dl;
                memset(pt, 1, sizeof pt);
                for (int i = 0; i < N; i++) {
                    uint64_t t0 = pqake_now_ns(), c0 = pqake_rdtsc();
                    rl = sizeof rec;
                    pqake_seal(&SU, pt, sizes[z], rec, &rl);
                    pqake_open(&SG, rec, rl, dec, &dl);
                    C[i] = (double)(pqake_rdtsc() - c0); T[i] = (pqake_now_ns() - t0) / 1e3;
                }
                stats a = summarize(T, N), c = summarize(C, N);
                fprintf(ft, "%s,%zu,%zu,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.0f,%.0f\n", s->sym->name, sizes[z], rl,
                        N, a.mean, a.sd, a.median, a.p95, a.ci95, a.min, a.max, c.mean, c.median);
            }
        }
        fprintf(fm, "-,-,session_state,%zu\n-,-,party_state,%zu\n", sizeof(pqake_session), sizeof(pqake_party));
        world_free(&W[0]);
        world_free(&W[1]);
    }
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    fprintf(fm, "ALL,-,process_max_rss,%ld\n", ru.ru_maxrss * 1024);
    fclose(fp); fclose(fh); fclose(fr); fclose(fm); fclose(fo); fclose(ft);
    pqake_cleanup();
    return 0;
}
