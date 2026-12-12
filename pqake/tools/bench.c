/* bench.c — publication-grade microbenchmarks for the PQ-AKE.
 *
 * Usage: pqake_bench <outdir> <platform-tag> [iterations]
 * Produces CSV files:
 *   <outdir>/primitives_<tag>.csv  per-primitive latency + cycles (mean, sd, median, p95, ci95)
 *   <outdir>/handshake_<tag>.csv   per-step / per-party / total computation, message sizes
 *   <outdir>/memory_<tag>.csv      stack high-water per party, key/cert storage
 *   <outdir>/telemetry_<tag>.csv   AEAD seal+open latency per payload size
 *   <outdir>/oplog_<tag>.csv       op counts per party per handshake (feeds the ns-3 cost model)
 */
#define _GNU_SOURCE
#include "pqake.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

/* ------------------------------------------------------------ statistics */
typedef struct { double mean, sd, median, p95, ci95, min, max; } stats;
static int dcmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}
static stats summarize(double *v, int n) {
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

/* ------------------------------------------------------------ fixtures */
static const uint8_t ID_U[8] = "UAV-0001", ID_G[8] = "GCS-0001";
typedef struct { pqake_ta ta; pqake_party *u, *g; } world;
static uint64_t rt_clock(void *c) {
    (void)c;
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000000ull + (uint64_t)t.tv_nsec / 1000;
}
static void world_setup(world *w, const pqake_suite *s) {
    w->u = calloc(1, sizeof(pqake_party));
    w->g = calloc(1, sizeof(pqake_party));
    pqake_ta_init(&w->ta, s);
    uint64_t now = rt_clock(NULL);
    pqake_party_register(w->u, &w->ta, 'U', ID_U, 86400ull * 1000000, now);
    pqake_party_register(w->g, &w->ta, 'G', ID_G, 86400ull * 1000000, now);
    pqake_party_add_peer(w->u, w->g);
    pqake_party_add_peer(w->g, w->u);
    w->u->skew_us = w->g->skew_us = 60ull * 1000000;
}

/* ------------------------------------------------------------ stack painting */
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

/* handshake state shared between painted steps */
static uint8_t M1[PQAKE_MAX_MSG], M2[PQAKE_MAX_MSG], M3[PQAKE_MAX_MSG];
static size_t L1, L2, L3;
static pqake_session SU, SG;
static int RC;
static void noop(void *a) { (void)a; }
static void step1(void *a) { (void)a; L1 = PQAKE_MAX_MSG; RC |= pqake_uav_build_m1(&SU, ID_G, M1, &L1); }
static void step2(void *a) { (void)a; L2 = PQAKE_MAX_MSG; RC |= pqake_gcs_process_m1(&SG, M1, L1, M2, &L2); }
static void step3(void *a) { (void)a; L3 = PQAKE_MAX_MSG; RC |= pqake_uav_process_m2(&SU, M2, L2, M3, &L3); }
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

static void emit(FILE *f, const char *suite, const char *what, int n) {
    stats t = summarize(T, n), c = summarize(C, n);
    fprintf(f, "%s,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.0f,%.0f\n", suite, what, n, t.mean,
            t.sd, t.median, t.p95, t.ci95, t.min, t.max, c.mean, c.median);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s outdir tag [iters]\n", argv[0]); return 1; }
    const char *dir = argv[1], *tag = argv[2];
    int N = argc > 3 ? atoi(argv[3]) : 1000;
    if (N > MAXN) N = MAXN;
    if (pqake_init()) return 1;
    { /* bring the core to its steady-state frequency before measuring */
        volatile uint64_t x = 0; uint64_t t_end = pqake_now_ns() + 2000000000ull;
        while (pqake_now_ns() < t_end) for (int i = 0; i < 100000; i++) x += i;
    }

    FILE *fp = openf(dir, "primitives", tag,
                     "suite,op,n,mean_us,sd_us,median_us,p95_us,ci95_us,min_us,max_us,mean_cycles,median_cycles");
    FILE *fh = openf(dir, "handshake", tag,
                     "suite,mode,metric,n,mean_us,sd_us,median_us,p95_us,ci95_us,min_us,max_us,mean_cycles,median_cycles");
    FILE *fm = openf(dir, "memory", tag, "suite,mode,metric,bytes");
    FILE *ft = openf(dir, "telemetry", tag, "suite,payload_bytes,record_bytes,n,mean_us,sd_us,median_us,p95_us,ci95_us,min_us,max_us,mean_cycles,median_cycles");
    FILE *fo = openf(dir, "oplog", tag, "suite,mode,party,op,count,bytes,mean_ns_per_handshake");

    const uint8_t modes[3] = {0, PQAKE_FLAG_CACHED_CERT, PQAKE_FLAG_EPHEMERAL};
    const char *mname[3] = {"full", "cached", "ephemeral"};

    for (size_t si = 0; si < pqake_suite_count(); si++) {
        const pqake_suite *s = pqake_suite_at(si);
        fprintf(stderr, "[%s] %s\n", tag, s->name);
        world w;
        world_setup(&w, s);
        const pqake_kem *k = s->kem;
        const pqake_sig *g = s->sig;
        uint8_t pk[PQAKE_MAX_PK], sk[PQAKE_MAX_SK], ct[PQAKE_MAX_CT], ss[64], sig[PQAKE_MAX_SIG],
            msg[1500];
        size_t sl;
        memset(msg, 7, sizeof msg);
        uint64_t t0, c0;
        int nk = N;
        int nkg = strstr(g->name, "Falcon") ? (N > 200 ? 200 : N) : N; /* Falcon keygen is slow & offline */

#define MEASURE(label, n, stmt)                                                                     \
    for (int i = 0; i < ((n) < 100 ? (n) : 100); i++) { stmt; } /* warm-up (caches, DVFS) */       \
    for (int i = 0; i < (n); i++) {                                                                \
        t0 = pqake_now_ns(); c0 = pqake_rdtsc();                                                   \
        stmt;                                                                                      \
        C[i] = (double)(pqake_rdtsc() - c0); T[i] = (pqake_now_ns() - t0) / 1e3;                   \
    }                                                                                              \
    emit(fp, s->name, label, n);

        MEASURE("kem_keygen", N, k->keypair(k, pk, sk));
        MEASURE("kem_encaps", N, k->encaps(k, ct, ss, pk));
        MEASURE("kem_decaps", N, k->decaps(k, ss, ct, sk));
        MEASURE("sig_keygen", nkg, g->keypair(g, pk, sk));
        double siglen_sum = 0;
        MEASURE("sig_sign", nk, (sl = 0, g->sign(g, sig, &sl, msg, 1024, sk), siglen_sum += sl));
        MEASURE("sig_verify", nk, g->verify(g, msg, 1024, sig, sl, pk));
        uint8_t out64[64], kbuf[16] = {0}, nb[16] = {0}, cbuf[2048];
        size_t cl;
        MEASURE("kdf_160B", N, s->sym->kdf64(out64, msg, 160));
        MEASURE("hash_1500B", N, s->sym->hash32(out64, msg, 1500));
        MEASURE("aead_enc_24B", N, s->sym->aead_enc(cbuf, &cl, msg, 24, msg, 18, nb, kbuf));
        fprintf(fm, "%s,-,sig_avg_bytes,%.1f\n", s->name, siglen_sum / (nk ? nk : 1));

        /* certificate verification (TA signature over the TBS) */
        pqake_cert_view cv;
        pqake_cert_parse(s, w.u->cert, w.u->cert_len, &cv);
        MEASURE("cert_verify", nk, g->verify(g, w.u->cert, cv.tbs_len, cv.ta_sig, cv.ta_sig_len, w.u->ta_vk));

        /* storage footprint */
        fprintf(fm, "%s,-,kem_ek,%zu\n%s,-,kem_dk,%zu\n%s,-,kem_ct,%zu\n%s,-,sig_pk,%zu\n%s,-,sig_sk,%zu\n%s,-,sig_max,%zu\n%s,-,cert,%zu\n",
                s->name, k->pk_len, s->name, k->sk_len, s->name, k->ct_len, s->name, g->pk_len,
                s->name, g->sk_len, s->name, g->sig_max, s->name, w.u->cert_len);
        fprintf(fm, "%s,-,uav_secret_storage,%zu\n", s->name, k->sk_len + g->sk_len);
        fprintf(fm, "%s,-,uav_total_provisioned,%zu\n", s->name,
                k->pk_len + k->sk_len + g->pk_len + g->sk_len + w.u->cert_len + g->pk_len + w.g->cert_len);

        /* --------------------------------------------- full handshake */
        for (int m = 0; m < 3; m++) {
            static double tb[4][MAXN], cb[4][MAXN], tu[MAXN], tg[MAXN], tt[MAXN], cu[MAXN], cg[MAXN], ctot[MAXN];
            pqake_oplog accU, accG;
            pqake_oplog_reset(&accU);
            pqake_oplog_reset(&accG);
            size_t l1 = 0, l2 = 0, l3 = 0;
            int bad = 0;
            for (int i = 0; i < N; i++) {
                pqake_session_init(&SU, w.u, modes[m]);
                pqake_session_init(&SG, w.g, 0);
                RC = 0;
                uint64_t a, b;
                void (*steps[4])(void *) = {step1, step2, step3, step4};
                for (int st = 0; st < 4; st++) {
                    a = pqake_now_ns(); b = pqake_rdtsc();
                    steps[st](NULL);
                    cb[st][i] = (double)(pqake_rdtsc() - b);
                    tb[st][i] = (pqake_now_ns() - a) / 1e3;
                }
                bad |= RC;
                tu[i] = tb[0][i] + tb[2][i];
                tg[i] = tb[1][i] + tb[3][i];
                tt[i] = tu[i] + tg[i];
                cu[i] = cb[0][i] + cb[2][i];
                cg[i] = cb[1][i] + cb[3][i];
                ctot[i] = cu[i] + cg[i];
                for (int o = 0; o < OP__COUNT; o++) {
                    accU.count[o] += SU.log.count[o]; accU.ns[o] += SU.log.ns[o]; accU.bytes[o] += SU.log.bytes[o];
                    accG.count[o] += SG.log.count[o]; accG.ns[o] += SG.log.ns[o]; accG.bytes[o] += SG.log.bytes[o];
                }
                l1 = L1; l2 = L2; l3 = L3;
            }
            if (bad) fprintf(stderr, "  !! handshake failures in %s/%s\n", s->name, mname[m]);
            const char *names[4] = {"uav_build_m1", "gcs_process_m1_build_m2", "uav_process_m2_build_m3",
                                    "gcs_process_m3"};
            for (int st = 0; st < 4; st++) {
                memcpy(T, tb[st], N * sizeof(double));
                memcpy(C, cb[st], N * sizeof(double));
                stats a = summarize(T, N), c = summarize(C, N);
                fprintf(fh, "%s,%s,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.0f,%.0f\n", s->name, mname[m],
                        names[st], N, a.mean, a.sd, a.median, a.p95, a.ci95, a.min, a.max, c.mean, c.median);
            }
            double *tv[3] = {tu, tg, tt}, *cv2[3] = {cu, cg, ctot};
            const char *pn[3] = {"uav_compute_total", "gcs_compute_total", "handshake_compute_total"};
            for (int q = 0; q < 3; q++) {
                memcpy(T, tv[q], N * sizeof(double));
                memcpy(C, cv2[q], N * sizeof(double));
                stats a = summarize(T, N), c = summarize(C, N);
                fprintf(fh, "%s,%s,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.0f,%.0f\n", s->name, mname[m],
                        pn[q], N, a.mean, a.sd, a.median, a.p95, a.ci95, a.min, a.max, c.mean, c.median);
            }
            fprintf(fh, "%s,%s,bytes_m1,1,%zu,0,%zu,%zu,0,%zu,%zu,0,0\n", s->name, mname[m], l1, l1, l1, l1, l1);
            fprintf(fh, "%s,%s,bytes_m2,1,%zu,0,%zu,%zu,0,%zu,%zu,0,0\n", s->name, mname[m], l2, l2, l2, l2, l2);
            fprintf(fh, "%s,%s,bytes_m3,1,%zu,0,%zu,%zu,0,%zu,%zu,0,0\n", s->name, mname[m], l3, l3, l3, l3, l3);
            fprintf(fh, "%s,%s,bytes_total,1,%zu,0,%zu,%zu,0,%zu,%zu,0,0\n", s->name, mname[m], l1 + l2 + l3,
                    l1 + l2 + l3, l1 + l2 + l3, l1 + l2 + l3, l1 + l2 + l3);
            for (int o = 0; o < OP__COUNT; o++) {
                if (accU.count[o]) fprintf(fo, "%s,%s,uav,%s,%.2f,%.1f,%.1f\n", s->name, mname[m], pqake_op_name(o),
                                           (double)accU.count[o] / N, (double)accU.bytes[o] / N, (double)accU.ns[o] / N);
                if (accG.count[o]) fprintf(fo, "%s,%s,gcs,%s,%.2f,%.1f,%.1f\n", s->name, mname[m], pqake_op_name(o),
                                           (double)accG.count[o] / N, (double)accG.bytes[o] / N, (double)accG.ns[o] / N);
            }
            /* stack high-water mark per party */
            pqake_session_init(&SU, w.u, modes[m]);
            pqake_session_init(&SG, w.g, 0);
            RC = 0;
            size_t base = run_painted(noop, NULL); /* glibc places static TLS inside a user stack */
            size_t s1 = run_painted(step1, NULL) - base, s2 = run_painted(step2, NULL) - base;
            size_t s3 = run_painted(step3, NULL) - base, s4 = run_painted(step4, NULL) - base;
            fprintf(fm, "%s,%s,tls_baseline_excluded,%zu\n", s->name, mname[m], base);
            fprintf(fm, "%s,%s,uav_stack_peak,%zu\n", s->name, mname[m], s1 > s3 ? s1 : s3);
            fprintf(fm, "%s,%s,gcs_stack_peak,%zu\n", s->name, mname[m], s2 > s4 ? s2 : s4);
            fprintf(fm, "%s,%s,session_state,%zu\n", s->name, mname[m], sizeof(pqake_session));
        }

        /* --------------------------------------------- telemetry */
        pqake_session_init(&SU, w.u, 0);
        pqake_session_init(&SG, w.g, 0);
        step1(NULL); step2(NULL); step3(NULL); step4(NULL);
        size_t sizes[] = {17, 36, 64, 128, 255, 512, 1024};
        for (size_t z = 0; z < sizeof sizes / sizeof *sizes; z++) {
            uint8_t pt[1100], rec[1200], dec[1200];
            size_t rl = 0, dl;
            memset(pt, 1, sizeof pt);
            for (int i = 0; i < N; i++) {
                t0 = pqake_now_ns(); c0 = pqake_rdtsc();
                rl = sizeof rec;
                pqake_seal(&SU, pt, sizes[z], rec, &rl);
                pqake_open(&SG, rec, rl, dec, &dl);
                C[i] = (double)(pqake_rdtsc() - c0); T[i] = (pqake_now_ns() - t0) / 1e3;
            }
            stats a = summarize(T, N), c = summarize(C, N);
            fprintf(ft, "%s,%zu,%zu,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.0f,%.0f\n", s->name, sizes[z], rl, N,
                    a.mean, a.sd, a.median, a.p95, a.ci95, a.min, a.max, c.mean, c.median);
        }
        free(w.u);
        free(w.g);
    }
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    fprintf(fm, "ALL,-,process_max_rss,%ld\n", ru.ru_maxrss * 1024);
    fclose(fp); fclose(fh); fclose(fm); fclose(ft); fclose(fo);
    pqake_cleanup();
    return 0;
}
