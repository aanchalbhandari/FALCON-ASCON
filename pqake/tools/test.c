#define _POSIX_C_SOURCE 200809L
/* test.c — correctness and security-property tests for the PQ-AKE implementation */
#include "pqake.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int crypto_aead_encrypt(unsigned char *, unsigned long long *, const unsigned char *,
                        unsigned long long, const unsigned char *, unsigned long long,
                        const unsigned char *, const unsigned char *, const unsigned char *);
int crypto_hash(unsigned char *, const unsigned char *, unsigned long long);

static int fails = 0, passes = 0;
#define CHECK(cond, ...)                                                                           \
    do {                                                                                           \
        if (cond) passes++;                                                                        \
        else { fails++; printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
    } while (0)

/* --------------------------------------------------- Ascon KAT verification */
static size_t unhex(uint8_t *o, const char *h) {
    size_t n = 0;
    while (h[0] && h[1] && h[0] != '\n' && h[0] != '\r') { sscanf(h, "%2hhx", &o[n++]); h += 2; }
    return n;
}
static const char *val(const char *line, const char *key) {
    size_t k = strlen(key);
    if (strncmp(line, key, k) || strncmp(line + k, " = ", 3)) return NULL;
    return line + k + 3;
}
static void test_ascon_kat(void) {
    char path[512], line[4096];
    snprintf(path, sizeof path, "%s/LWC_AEAD_KAT_128_128.txt", ASCON_KAT_DIR);
    FILE *f = fopen(path, "r");
    CHECK(f != NULL, "open %s", path);
    if (!f) return;
    uint8_t K[16], N[16], P[256], A[256], C[512], out[512];
    size_t pl = 0, al = 0, cl = 0;
    int n = 0, ok = 0;
    const char *v;
    while (fgets(line, sizeof line, f)) {
        if ((v = val(line, "Key"))) unhex(K, v);
        else if ((v = val(line, "Nonce"))) unhex(N, v);
        else if ((v = val(line, "PT"))) pl = unhex(P, v);
        else if ((v = val(line, "AD"))) al = unhex(A, v);
        else if ((v = val(line, "CT"))) {
            cl = unhex(C, v);
            unsigned long long ol = 0;
            crypto_aead_encrypt(out, &ol, P, pl, A, al, NULL, N, K);
            n++;
            ok += (ol == cl && !memcmp(out, C, cl));
        }
    }
    fclose(f);
    printf("  Ascon-AEAD128 KAT: %d/%d vectors match\n", ok, n);
    CHECK(n > 1000 && ok == n, "AEAD KAT mismatch");

    snprintf(path, sizeof path, "%s/LWC_XOF_KAT_128_512.txt", ASCON_KAT_DIR);
    f = fopen(path, "r");
    CHECK(f != NULL, "open %s", path);
    if (!f) return;
    uint8_t M[2048], MD[64], h[64];
    size_t ml = 0;
    n = ok = 0;
    while (fgets(line, sizeof line, f)) {
        if ((v = val(line, "Msg"))) ml = unhex(M, v);
        else if ((v = val(line, "MD"))) {
            unhex(MD, v);
            crypto_hash(h, M, ml);
            n++;
            ok += !memcmp(h, MD, 64);
        }
    }
    fclose(f);
    printf("  Ascon-XOF128 KAT:  %d/%d vectors match\n", ok, n);
    CHECK(n > 1000 && ok == n, "XOF KAT mismatch");
}

/* --------------------------------------------------- protocol fixtures */
static uint64_t g_clock_offset = 0;
static uint64_t skewed_clock(void *ctx) {
    (void)ctx;
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000000ull + (uint64_t)t.tv_nsec / 1000 + g_clock_offset;
}

typedef struct {
    pqake_ta ta;
    pqake_party *uav, *gcs;
} world;

static const uint8_t ID_U[8] = {'U', 'A', 'V', '-', '0', '0', '0', '1'};
static const uint8_t ID_G[8] = {'G', 'C', 'S', '-', '0', '0', '0', '1'};

static void world_init(world *w, const pqake_suite *s) {
    w->uav = calloc(1, sizeof(pqake_party));
    w->gcs = calloc(1, sizeof(pqake_party));
    pqake_ta_init(&w->ta, s);
    uint64_t now = skewed_clock(NULL);
    pqake_party_register(w->uav, &w->ta, 'U', ID_U, 3600ull * 1000000, now);
    pqake_party_register(w->gcs, &w->ta, 'G', ID_G, 3600ull * 1000000, now);
    pqake_party_add_peer(w->uav, w->gcs);
    pqake_party_add_peer(w->gcs, w->uav);
    pqake_party_set_clock(w->uav, skewed_clock, NULL);
    pqake_party_set_clock(w->gcs, skewed_clock, NULL);
}
static void world_free(world *w) { free(w->uav); free(w->gcs); }

static uint8_t m1[PQAKE_MAX_MSG], m2[PQAKE_MAX_MSG], m3[PQAKE_MAX_MSG];
static size_t l1, l2, l3;
static pqake_session su, sg;

static int handshake(world *w, uint8_t flags, int *e1, int *e2, int *e3, int *e4) {
    pqake_session_init(&su, w->uav, flags);
    pqake_session_init(&sg, w->gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    *e1 = pqake_uav_build_m1(&su, ID_G, m1, &l1);
    *e2 = pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    *e3 = pqake_uav_process_m2(&su, m2, l2, m3, &l3);
    *e4 = pqake_gcs_process_m3(&sg, m3, l3);
    return !*e1 && !*e2 && !*e3 && !*e4;
}

static int zero(const uint8_t *p, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= p[i];
    return d == 0;
}

static void test_suite(const pqake_suite *s) {
    printf("[suite %-10s] KEM=%s SIG=%s SYM=%s\n", s->name, s->kem->name, s->sig->name, s->sym->name);
    world w;
    world_init(&w, s);
    int e1, e2, e3, e4;
    uint8_t modes[3] = {0, PQAKE_FLAG_CACHED_CERT, PQAKE_FLAG_EPHEMERAL};
    const char *mname[3] = {"full-cert", "cached-cert", "ephemeral(FS)"};
    for (int m = 0; m < 3; m++) {
        int ok = handshake(&w, modes[m], &e1, &e2, &e3, &e4);
        CHECK(ok, "%s handshake failed: %s/%s/%s/%s", mname[m], pqake_strerror(e1), pqake_strerror(e2),
              pqake_strerror(e3), pqake_strerror(e4));
        CHECK(!memcmp(su.k_u2g, sg.k_u2g, 16) && !memcmp(su.k_g2u, sg.k_g2u, 16) &&
                  !memcmp(su.sid, sg.sid, 16), "%s session keys differ", mname[m]);
        CHECK(su.secrets_erased && sg.secrets_erased && zero(su.ss1, 64) && zero(su.ss2, 64) &&
                  zero(sg.ss1, 64) && zero(sg.ss2, 64), "%s ss1/ss2 not erased", mname[m]);
        printf("  %-14s |M1|=%5zu |M2|=%5zu |M3|=%3zu total=%5zu B\n", mname[m], l1, l2, l3, l1 + l2 + l3);
    }

    /* telemetry */
    handshake(&w, 0, &e1, &e2, &e3, &e4);
    uint8_t pt[64] = "MAVLink HEARTBEAT/GPS_RAW_INT payload ...", rec[128], dec[128];
    size_t rl = sizeof rec, dl = 0;
    CHECK(!pqake_seal(&su, pt, 40, rec, &rl) && rl == 40 + PQAKE_DATA_OVERHEAD, "seal");
    CHECK(!pqake_open(&sg, rec, rl, dec, &dl) && dl == 40 && !memcmp(dec, pt, 40), "open");
    CHECK(pqake_open(&sg, rec, rl, dec, &dl) == PQAKE_ERR_REPLAY, "telemetry replay not detected");
    rec[12] ^= 1;
    CHECK(pqake_open(&sg, rec, rl, dec, &dl) != PQAKE_OK, "telemetry tamper not detected");
    rl = sizeof rec;
    CHECK(!pqake_seal(&sg, pt, 40, rec, &rl) && !pqake_open(&su, rec, rl, dec, &dl), "downlink");

    /* ---- attacks ---- */
    /* (a) tampered M1 (bit flip in ct1) -> signature failure */
    pqake_session_init(&su, w.uav, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    m1[20] ^= 0x40;
    CHECK(pqake_gcs_process_m1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_SIG, "tampered M1 accepted");
    /* (b) replayed M1 */
    pqake_session_init(&su, w.uav, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    CHECK(!pqake_gcs_process_m1(&sg, m1, l1, m2, &l2), "fresh M1 rejected");
    pqake_session_init(&sg, w.gcs, 0); l2 = PQAKE_MAX_MSG;
    CHECK(pqake_gcs_process_m1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_REPLAY, "replayed M1 accepted");
    /* (c) stale M1 (delayed 5 s > 2 s window) */
    pqake_session_init(&su, w.uav, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    g_clock_offset = 5000000;
    CHECK(pqake_gcs_process_m1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_STALE, "stale M1 accepted");
    g_clock_offset = 0;
    /* (d) impersonation: attacker registered by a rogue TA */
    pqake_ta rogue;
    pqake_ta_init(&rogue, s);
    pqake_party *evil = calloc(1, sizeof *evil);
    pqake_party_register(evil, &rogue, 'U', ID_U, 3600ull * 1000000, skewed_clock(NULL));
    pqake_party_add_peer(evil, w.gcs);
    pqake_session_init(&su, evil, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    CHECK(pqake_gcs_process_m1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_CERT, "rogue-TA cert accepted");
    /* (e) cached mode with unknown fingerprint */
    pqake_session_init(&su, evil, PQAKE_FLAG_CACHED_CERT); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    CHECK(pqake_gcs_process_m1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_CERT, "unknown cached cert accepted");
    free(evil);
    /* (f) expired certificate */
    pqake_party *old = calloc(1, sizeof *old);
    pqake_party_register(old, &w.ta, 'U', ID_U, 1, skewed_clock(NULL) - 10000000);
    pqake_party_add_peer(old, w.gcs);
    pqake_session_init(&su, old, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    CHECK(pqake_gcs_process_m1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_CERT, "expired cert accepted");
    free(old);
    /* (g) tampered M2 -> UAV rejects */
    pqake_session_init(&su, w.uav, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    m2[30] ^= 1;
    CHECK(pqake_uav_process_m2(&su, m2, l2, m3, &l3) == PQAKE_ERR_SIG, "tampered M2 accepted");
    /* (h) downgrade: attacker clears flags in M2 for an ephemeral session */
    pqake_session_init(&su, w.uav, PQAKE_FLAG_EPHEMERAL); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    m2[2] = 0;
    CHECK(pqake_uav_process_m2(&su, m2, l2, m3, &l3) != PQAKE_OK, "flag downgrade accepted");
    /* (i) tampered M3 -> key confirmation fails */
    pqake_session_init(&su, w.uav, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    pqake_uav_process_m2(&su, m2, l2, m3, &l3);
    m3[15] ^= 1;
    CHECK(pqake_gcs_process_m3(&sg, m3, l3) == PQAKE_ERR_AEAD, "tampered M3 accepted");
    CHECK(sg.state == ST_FAILED && sg.secrets_erased, "failed session not wiped");
    /* (j) M2 for a different UAV (identity misbinding): GCS's sigma2 binds ID_U */
    pqake_session_init(&su, w.uav, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    w.uav->id[7] ^= 1; /* victim with a different identity receives the M2 */
    CHECK(pqake_uav_process_m2(&su, m2, l2, m3, &l3) == PQAKE_ERR_SIG, "misbound M2 accepted");
    w.uav->id[7] ^= 1;
    /* (k) MITM replaces ct1 with its own encapsulation (but cannot re-sign) */
    pqake_session_init(&su, w.uav, 0); pqake_session_init(&sg, w.gcs, 0);
    l1 = l2 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    {
        uint8_t ct[PQAKE_MAX_CT], ss[64];
        s->kem->encaps(s->kem, ct, ss, w.gcs->ek);
        memcpy(m1 + 11, ct, s->kem->ct_len);
    }
    CHECK(pqake_gcs_process_m1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_SIG, "MITM ct1 substitution accepted");
    world_free(&w);
}

/* ===================================================== v2 modes: KEMAUTH, tickets, resumption */
static void world_init_kem(world *w, const pqake_suite *s) {
    w->uav = calloc(1, sizeof(pqake_party));
    w->gcs = calloc(1, sizeof(pqake_party));
    pqake_ta_init(&w->ta, s);
    uint64_t now = skewed_clock(NULL);
    pqake_party_register_ex(w->uav, &w->ta, 'U', ID_U, 3600ull * 1000000, now, 1);
    pqake_party_register_ex(w->gcs, &w->ta, 'G', ID_G, 3600ull * 1000000, now, 1);
    pqake_party_add_peer(w->uav, w->gcs);
    pqake_party_add_peer(w->gcs, w->uav);
    pqake_party_set_clock(w->uav, skewed_clock, NULL);
    pqake_party_set_clock(w->gcs, skewed_clock, NULL);
}
static int keys_equal(void) {
    return !memcmp(su.k_u2g, sg.k_u2g, 16) && !memcmp(su.k_g2u, sg.k_g2u, 16) && !memcmp(su.sid, sg.sid, 16);
}
static int resume(pqake_party *u, pqake_party *g, const pqake_ticket *t, uint8_t flags, int *e) {
    pqake_session_init(&su, u, flags);
    pqake_session_init(&sg, g, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    e[0] = pqake_uav_build_r1(&su, t, m1, &l1);
    e[1] = e[0] ? -99 : pqake_gcs_process_r1(&sg, m1, l1, m2, &l2);
    e[2] = e[1] ? -99 : pqake_uav_process_r2(&su, m2, l2, m3, &l3);
    e[3] = e[2] ? -99 : pqake_gcs_process_m3(&sg, m3, l3);
    return !e[0] && !e[1] && !e[2] && !e[3];
}
static void test_v2(const pqake_suite *s) {
    int e1, e2, e3, e4, e[4];
    world w, wk;
    world_init(&w, s);
    world_init_kem(&wk, s);
    /* KEM-authenticated modes, with KEM-only (v2) certificates */
    uint8_t km[4] = {PQAKE_FLAG_KEMAUTH, PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_CACHED_CERT,
                     PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_EPHEMERAL,
                     PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_EPHEMERAL | PQAKE_FLAG_CACHED_CERT};
    const char *kn[4] = {"kemauth", "kemauth+cached", "kemauth+eph", "kemauth+eph+cached"};
    for (int m = 0; m < 4; m++) {
        int ok = handshake(&wk, km[m], &e1, &e2, &e3, &e4);
        CHECK(ok && keys_equal(), "%s failed: %s/%s/%s/%s", kn[m], pqake_strerror(e1), pqake_strerror(e2),
              pqake_strerror(e3), pqake_strerror(e4));
        CHECK(zero(su.ss3, 64) && zero(sg.ss3, 64), "%s ss3 not erased", kn[m]);
        printf("  %-18s |M1|=%5zu |M2|=%5zu |M3|=%3zu total=%5zu B\n", kn[m], l1, l2, l3, l1 + l2 + l3);
    }
    /* KEMAUTH also works with v1 certificates (that carry an unused signature key) */
    CHECK(handshake(&w, PQAKE_FLAG_KEMAUTH, &e1, &e2, &e3, &e4) && keys_equal(), "kemauth with v1 cert");
    /* a KEM-only certificate must not be accepted in signed mode */
    CHECK(!handshake(&wk, 0, &e1, &e2, &e3, &e4), "kem-only cert accepted in signed mode");
    /* attacks on KEMAUTH */
    pqake_session_init(&su, wk.uav, PQAKE_FLAG_KEMAUTH); pqake_session_init(&sg, wk.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    m2[l2 - 20] ^= 1; /* flip a bit in the ticket-free body (ts2/cert block) */
    CHECK(pqake_uav_process_m2(&su, m2, l2, m3, &l3) != PQAKE_OK, "kemauth: tampered M2 accepted");
    /* MITM substitutes ct1 (encapsulates to ek_G itself): GCS answers, but UAV rejects the tag */
    pqake_session_init(&su, wk.uav, PQAKE_FLAG_KEMAUTH); pqake_session_init(&sg, wk.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    { uint8_t ct[PQAKE_MAX_CT], ss[64]; s->kem->encaps(s->kem, ct, ss, wk.gcs->ek); memcpy(m1 + 11, ct, s->kem->ct_len); }
    e2 = pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    e3 = e2 ? e2 : pqake_uav_process_m2(&su, m2, l2, m3, &l3);
    CHECK(e3 == PQAKE_ERR_CONF, "kemauth: MITM ct1 substitution not detected (%s)", pqake_strerror(e3));
    /* impersonated GCS (attacker with its own KEM key, rogue TA) -> UAV rejects certificate or tag */
    pqake_ta rogue; pqake_ta_init(&rogue, s);
    pqake_party *evilg = calloc(1, sizeof *evilg);
    pqake_party_register_ex(evilg, &rogue, 'G', ID_G, 3600ull * 1000000, skewed_clock(NULL), 1);
    pqake_party_add_peer(evilg, wk.uav);
    pqake_party_set_clock(evilg, skewed_clock, NULL);
    pqake_session_init(&su, wk.uav, PQAKE_FLAG_KEMAUTH); pqake_session_init(&sg, evilg, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1);
    e2 = pqake_gcs_process_m1(&sg, m1, l1, m2, &l2); /* evil GCS cannot decapsulate ct1 correctly */
    e3 = e2 ? e2 : pqake_uav_process_m2(&su, m2, l2, m3, &l3);
    CHECK(e3 != PQAKE_OK, "kemauth: GCS impersonation accepted");
    free(evilg);
    /* tampered M3 under KEMAUTH */
    pqake_session_init(&su, wk.uav, PQAKE_FLAG_KEMAUTH); pqake_session_init(&sg, wk.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1); pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    pqake_uav_process_m2(&su, m2, l2, m3, &l3); m3[12] ^= 1;
    CHECK(pqake_gcs_process_m3(&sg, m3, l3) != PQAKE_OK, "kemauth: tampered M3 accepted");
    /* policy: GCS requires forward secrecy -> non-ephemeral M1 refused (downgrade) */
    wk.gcs->require_flags = PQAKE_FLAG_EPHEMERAL;
    CHECK(!handshake(&wk, PQAKE_FLAG_KEMAUTH, &e1, &e2, &e3, &e4) && e2 == PQAKE_ERR_POLICY, "policy downgrade accepted");
    CHECK(handshake(&wk, PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_EPHEMERAL, &e1, &e2, &e3, &e4), "policy-compliant rejected");
    wk.gcs->require_flags = 0;
    /* ablation flag refused unless explicitly allowed */
    CHECK(!handshake(&wk, PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_NOTH, &e1, &e2, &e3, &e4) && e2 == PQAKE_ERR_POLICY, "NOTH accepted by default");
    /* NEGATIVE RESULT (documented): without transcript binding, KEMAUTH no longer authenticates the
     * non-key fields of M2: a modified ts2 is accepted. With TH it is rejected (tested above). */
    wk.gcs->allow_ablation = 1;
    pqake_session_init(&su, wk.uav, PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_NOTH); pqake_session_init(&sg, wk.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1); pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    { size_t off_ts = 3 + 8 + s->kem->ct_len + 16; m2[off_ts + 7] ^= 1; } /* tamper ts2 low byte */
    e3 = pqake_uav_process_m2(&su, m2, l2, m3, &l3);
    printf("  [ablation] KEMAUTH without transcript hash, tampered ts2 -> %s (expected: accepted = binding lost)\n", pqake_strerror(e3));
    CHECK(e3 == PQAKE_OK, "ablation behaviour changed (update documentation)");
    pqake_session_init(&su, wk.uav, PQAKE_FLAG_KEMAUTH); pqake_session_init(&sg, wk.gcs, 0);
    l1 = l2 = l3 = PQAKE_MAX_MSG;
    pqake_uav_build_m1(&su, ID_G, m1, &l1); pqake_gcs_process_m1(&sg, m1, l1, m2, &l2);
    { size_t off_ts = 3 + 8 + s->kem->ct_len + 16; m2[off_ts + 7] ^= 1; }
    CHECK(pqake_uav_process_m2(&su, m2, l2, m3, &l3) == PQAKE_ERR_CONF, "with TH, tampered ts2 must be rejected");
    wk.gcs->allow_ablation = 0;

    /* tickets + resumption (signed and KEM-authenticated full handshakes) */
    world *ws[2] = {&w, &wk};
    uint8_t base[2] = {PQAKE_FLAG_CACHED_CERT, PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_CACHED_CERT};
    for (int k = 0; k < 2; k++) {
        pqake_ticket t, t2;
        CHECK(handshake(ws[k], base[k] | PQAKE_FLAG_TICKET, &e1, &e2, &e3, &e4) && keys_equal(), "ticket handshake");
        CHECK(!pqake_session_export_ticket(&su, &t), "export ticket");
        size_t full = l1 + l2 + l3;
        for (int eph = 0; eph < 2; eph++) {
            uint8_t f = eph ? PQAKE_FLAG_EPHEMERAL : 0;
            int ok = resume(ws[k]->uav, ws[k]->gcs, &t, f, e);
            CHECK(ok && keys_equal(), "resumption %s failed: %s/%s/%s/%s", eph ? "psk+kem" : "psk",
                  pqake_strerror(e[0]), pqake_strerror(e[1]), pqake_strerror(e[2]), pqake_strerror(e[3]));
            if (k == 0) printf("  resume-%-10s |R1|=%5zu |R2|=%5zu |M3|=%3zu total=%5zu B (full ticket handshake %zu B)\n",
                               eph ? "psk+kem" : "psk", l1, l2, l3, l1 + l2 + l3, full);
            /* the same (now used) ticket must be refused: single use */
            pqake_session_init(&sg, ws[k]->gcs, 0); l2 = PQAKE_MAX_MSG;
            CHECK(pqake_gcs_process_r1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_REPLAY ||
                  pqake_gcs_process_r1(&sg, m1, l1, m2, &l2) == PQAKE_ERR_TICKET, "ticket reuse accepted");
            CHECK(!pqake_session_export_ticket(&su, &t2), "rotated ticket");
            t = t2;
        }
        /* reuse of an old ticket after rotation (fresh R1) -> refused */
        pqake_ticket old = t; 
        CHECK(resume(ws[k]->uav, ws[k]->gcs, &t, 0, e), "resume with rotated ticket");
        pqake_ticket next;
        CHECK(!pqake_session_export_ticket(&su, &next), "export after resume");
        CHECK(!resume(ws[k]->uav, ws[k]->gcs, &old, 0, e) && e[1] == PQAKE_ERR_TICKET, "stale ticket accepted");
        /* forged ticket secret -> AEAD failure */
        t = next; t.rms[0] ^= 1;
        CHECK(!resume(ws[k]->uav, ws[k]->gcs, &t, 0, e) && e[1] == PQAKE_ERR_AEAD, "forged resumption accepted");
        t.rms[0] ^= 1; /* the failed attempt did not consume the ticket */
        CHECK(resume(ws[k]->uav, ws[k]->gcs, &t, 0, e), "ticket consumed by forged attempt");
        /* ticket of another UAV identity -> refused */
        pqake_session_export_ticket(&su, &t);
        ws[k]->uav->id[7] ^= 1;
        CHECK(!resume(ws[k]->uav, ws[k]->gcs, &t, 0, e), "ticket bound to other identity accepted");
        ws[k]->uav->id[7] ^= 1;
        /* tampered R2 -> UAV rejects */
        CHECK(resume(ws[k]->uav, ws[k]->gcs, &t, 0, e), "resume before tamper test");
        pqake_session_export_ticket(&su, &t);
        pqake_session_init(&su, ws[k]->uav, 0); pqake_session_init(&sg, ws[k]->gcs, 0);
        l1 = l2 = l3 = PQAKE_MAX_MSG;
        pqake_uav_build_r1(&su, &t, m1, &l1); pqake_gcs_process_r1(&sg, m1, l1, m2, &l2);
        m2[15] ^= 1;
        CHECK(pqake_uav_process_r2(&su, m2, l2, m3, &l3) != PQAKE_OK, "tampered R2 accepted");
        /* expired ticket */
        pqake_session_init(&su, ws[k]->uav, 0); pqake_session_init(&sg, ws[k]->gcs, 0);
        CHECK(handshake(ws[k], base[k] | PQAKE_FLAG_TICKET, &e1, &e2, &e3, &e4), "ticket handshake 2");
        pqake_session_export_ticket(&su, &t);
        t.expiry_us += 7200ull * 1000000; /* UAV-side expiry is advisory; GCS enforces its own */
        g_clock_offset = 3601ll * 1000000;
        int rok = resume(ws[k]->uav, ws[k]->gcs, &t, 0, e);
        g_clock_offset = 0;
        CHECK(!rok && e[1] == PQAKE_ERR_TICKET, "expired ticket accepted");
    }
    world_free(&w);
    world_free(&wk);
}

int main(void) {
    if (pqake_init()) { printf("init failed\n"); return 1; }
    printf("== Ascon (NIST SP 800-232) known-answer tests ==\n");
    test_ascon_kat();
    printf("== Protocol tests ==\n");
    for (size_t i = 0; i < pqake_suite_count(); i++) {
        test_suite(pqake_suite_at(i));
        if (pqake_suite_at(i)->kem->ct_len > 100) test_v2(pqake_suite_at(i)); /* PQ suites */
    }
    printf("\n%d checks passed, %d failed\n", passes, fails);
    pqake_cleanup();
    return fails ? 1 : 0;
}
