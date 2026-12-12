#define _POSIX_C_SOURCE 200809L
/* pqake.c — protocol engine for the ML-KEM + Falcon + Ascon UAV<->GCS AKE.
 *
 * Wire formats (all integers big-endian):
 *   Cert  = ver(1)=1 | suite(1) | role(1) | ID(8) | not_after_us(8) | ek | vk | siglen(2) | sig_TA
 *   M1    = 0x01 | suite | flags | ID_U(8) | ct1 | [epk_U] | N_U(16) | ts1(8) | CB_U | siglen(2) | sigma1
 *   M2    = 0x02 | suite | flags | ID_G(8) | ct2 | N_G(16) | ts2(8) | CB_G | siglen(2) | sigma2
 *   M3    = 0x03 | suite | ID_U(8) | AEAD_SK(conf(16) || ts3(8)) | tag(16)
 *   DATA  = 0x04 | seq(8) | AEAD_K(dir)(payload) | tag(16)
 *   CB    = certlen(2) | Cert        (full-certificate mode, as in the architecture figure)
 *         | fp(16)                   (cached-certificate mode: Cert pre-loaded at registration)
 *
 *   sigma1 = Sign(sk_U, "PQAKE-v1-M1" || ID_G || M1[..siglen))
 *   sigma2 = Sign(sk_G, "PQAKE-v1-M2" || ID_U || H(M1) || M2[..siglen))
 *   TH     = H(H(M1) || M2)
 *   SK     = Ascon-XOF128("PQAKE-v1-SK" || ss1 || ss2 || N_U || N_G || ID_U || ID_G || TH)  (512 bits)
 *            -> K_conf | K_u2g | K_g2u | SID
 *   conf, nonce3 = H("PQAKE-v1-M3" || TH)
 */
#include "pqake.h"

#include <oqs/oqs.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#if defined(__x86_64__)
#include <x86intrin.h>
#endif

/* ------------------------------------------------------------ utilities */
uint64_t pqake_now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
uint64_t pqake_rdtsc(void) {
#if defined(__x86_64__)
    return __rdtsc();
#else
    return pqake_now_ns();
#endif
}

static const char *OPNAMES[OP__COUNT] = {"kem_keygen", "kem_encaps", "kem_decaps", "sig_sign",
                                         "sig_verify", "kdf", "hash", "aead_enc", "aead_dec", "rng"};
const char *pqake_op_name(int op) { return (op >= 0 && op < OP__COUNT) ? OPNAMES[op] : "?"; }

void pqake_oplog_reset(pqake_oplog *l) { memset(l, 0, sizeof *l); }
uint64_t pqake_oplog_total_ns(const pqake_oplog *l) {
    uint64_t t = 0;
    for (int i = 0; i < OP__COUNT; i++) t += l->ns[i];
    return t;
}

const char *pqake_strerror(int e) {
    switch (e) {
    case PQAKE_OK: return "ok";
    case PQAKE_ERR_PARAM: return "bad parameter";
    case PQAKE_ERR_PARSE: return "malformed message";
    case PQAKE_ERR_STALE: return "stale timestamp";
    case PQAKE_ERR_REPLAY: return "replayed nonce";
    case PQAKE_ERR_CERT: return "certificate rejected";
    case PQAKE_ERR_SIG: return "signature invalid";
    case PQAKE_ERR_KEM: return "KEM failure";
    case PQAKE_ERR_AEAD: return "AEAD authentication failure";
    case PQAKE_ERR_CONF: return "key confirmation mismatch";
    case PQAKE_ERR_STATE: return "wrong protocol state";
    case PQAKE_ERR_IDENTITY: return "identity mismatch";
    case PQAKE_ERR_POLICY: return "mode refused by policy";
    case PQAKE_ERR_TICKET: return "resumption ticket rejected";
    default: return "internal error";
    }
}

#define TIMED(log, op, nbytes, stmt)                                                               \
    do {                                                                                           \
        uint64_t _t0 = pqake_now_ns();                                                             \
        stmt;                                                                                      \
        if (log) {                                                                                 \
            (log)->count[op]++;                                                                    \
            (log)->ns[op] += pqake_now_ns() - _t0;                                                 \
            (log)->bytes[op] += (nbytes);                                                          \
        }                                                                                          \
    } while (0)

/* RNG: default liboqs system RNG, overridable for deterministic simulation */
static pqake_rng_fn g_rng = NULL;
static void *g_rng_ctx = NULL;
static void oqs_rng_tramp(uint8_t *b, size_t n) { g_rng(g_rng_ctx, b, n); }
void pqake_set_rng(pqake_rng_fn fn, void *ctx) {
    g_rng = fn;
    g_rng_ctx = ctx;
    if (fn) OQS_randombytes_custom_algorithm(oqs_rng_tramp);
    else OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);
}
static void rng(pqake_oplog *l, uint8_t *b, size_t n) { TIMED(l, OP_RNG, n, OQS_randombytes(b, n)); }

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}
static void wipe(void *p, size_t n) { OQS_MEM_cleanse(p, n); }

static void put_u64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static uint64_t get_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

typedef struct { uint8_t *p; size_t len, cap; int err; } wbuf;
static void w_bytes(wbuf *w, const void *d, size_t n) {
    if (w->err || w->len + n > w->cap) { w->err = 1; return; }
    memcpy(w->p + w->len, d, n);
    w->len += n;
}
static void w_u8(wbuf *w, uint8_t v) { w_bytes(w, &v, 1); }
static void w_u16(wbuf *w, uint16_t v) { uint8_t b[2] = {(uint8_t)(v >> 8), (uint8_t)v}; w_bytes(w, b, 2); }
static void w_u64(wbuf *w, uint64_t v) { uint8_t b[8]; put_u64(b, v); w_bytes(w, b, 8); }

typedef struct { const uint8_t *p; size_t len, off; int err; } rbuf;
static const uint8_t *r_take(rbuf *r, size_t n) {
    if (r->err || r->off + n > r->len) { r->err = 1; return NULL; }
    const uint8_t *q = r->p + r->off;
    r->off += n;
    return q;
}
static uint8_t r_u8(rbuf *r) { const uint8_t *q = r_take(r, 1); return q ? q[0] : 0; }
static uint16_t r_u16(rbuf *r) { const uint8_t *q = r_take(r, 2); return q ? (uint16_t)(q[0] << 8 | q[1]) : 0; }
static uint64_t r_u64(rbuf *r) { const uint8_t *q = r_take(r, 8); return q ? get_u64(q) : 0; }

/* ------------------------------------------------------------ clock */
static uint64_t default_clock(void *ctx) {
    (void)ctx;
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000000ull + (uint64_t)t.tv_nsec / 1000;
}
void pqake_party_set_clock(pqake_party *p, pqake_clock_fn fn, void *ctx) {
    p->clock = fn ? fn : default_clock;
    p->clock_ctx = ctx;
}
uint64_t pqake_party_now(const pqake_party *p) { return p->clock(p->clock_ctx); }

static int fresh(const pqake_party *p, uint64_t ts) {
    uint64_t now = pqake_party_now(p);
    uint64_t d = now > ts ? now - ts : ts - now;
    return d <= p->skew_us;
}

/* replay cache: reject a (ID, nonce) pair seen within 2x the freshness window */
static int replay_seen(pqake_party *p, const uint8_t *id, const uint8_t *n) {
    uint64_t now = pqake_party_now(p);
    for (size_t i = 0; i < PQAKE_REPLAY_SLOTS; i++) {
        if (p->replay[i].ts == 0) continue;
        if (now > p->replay[i].ts + 2 * p->skew_us) continue; /* expired */
        if (!memcmp(p->replay[i].id, id, PQAKE_ID_LEN) && !memcmp(p->replay[i].n, n, PQAKE_NONCE_LEN))
            return 1;
    }
    return 0;
}
static void replay_add(pqake_party *p, const uint8_t *id, const uint8_t *n, uint64_t ts) {
    size_t i = p->replay_next++ % PQAKE_REPLAY_SLOTS;
    memcpy(p->replay[i].id, id, PQAKE_ID_LEN);
    memcpy(p->replay[i].n, n, PQAKE_NONCE_LEN);
    p->replay[i].ts = ts ? ts : 1;
}

/* ------------------------------------------------------------ certificates */

int pqake_cert_parse(const pqake_suite *s, const uint8_t *cert, size_t len, pqake_cert_view *v) {
    rbuf r = {cert, len, 0, 0};
    uint8_t ver = r_u8(&r);
    if (ver != 1 && ver != 2) return PQAKE_ERR_CERT;
    v->suite_id = r_u8(&r);
    v->role = r_u8(&r);
    const uint8_t *id = r_take(&r, PQAKE_ID_LEN);
    v->not_after_us = r_u64(&r);
    v->ek = r_take(&r, s->kem->pk_len);
    v->vk = ver == 1 ? r_take(&r, s->sig->pk_len) : NULL;
    v->tbs_len = r.off;
    v->ta_sig_len = r_u16(&r);
    v->ta_sig = r_take(&r, v->ta_sig_len);
    if (r.err || r.off != len || v->suite_id != s->id) return PQAKE_ERR_CERT;
    memcpy(v->id, id, PQAKE_ID_LEN);
    return PQAKE_OK;
}

static void cert_fp(const pqake_suite *s, uint8_t fp[PQAKE_FP_LEN], const uint8_t *c, size_t n) {
    uint8_t h[32];
    s->sym->hash32(h, c, n);
    memcpy(fp, h, PQAKE_FP_LEN);
}

int pqake_ta_init(pqake_ta *ta, const pqake_suite *suite) {
    memset(ta, 0, sizeof *ta);
    ta->suite = suite;
    return suite->sig->keypair(suite->sig, ta->vk, ta->sk) ? PQAKE_ERR_INTERNAL : PQAKE_OK;
}

/* Step 1: registration by the Trusted Authority (offline) */
int pqake_party_register(pqake_party *p, const pqake_ta *ta, uint8_t role, const uint8_t id[8],
                         uint64_t validity_us, uint64_t now_us) {
    return pqake_party_register_ex(p, ta, role, id, validity_us, now_us, 0);
}
int pqake_party_register_ex(pqake_party *p, const pqake_ta *ta, uint8_t role, const uint8_t id[8],
                            uint64_t validity_us, uint64_t now_us, int kem_only) {
    const pqake_suite *s = ta->suite;
    memset(p, 0, sizeof *p);
    p->suite = s;
    p->role = role;
    memcpy(p->id, id, PQAKE_ID_LEN);
    p->skew_us = 2000000; /* 2 s default freshness window */
    p->clock = default_clock;
    p->ticket_lifetime_us = 3600ull * 1000000ull;
    p->kem_only_cert = kem_only;
    if (s->kem->keypair(s->kem, p->ek, p->dk)) return PQAKE_ERR_KEM;
    if (!kem_only && s->sig->keypair(s->sig, p->vk, p->sk)) return PQAKE_ERR_SIG;
    wbuf w = {p->cert, 0, sizeof p->cert, 0};
    w_u8(&w, kem_only ? 2 : 1);
    w_u8(&w, s->id);
    w_u8(&w, role);
    w_bytes(&w, id, PQAKE_ID_LEN);
    w_u64(&w, now_us + validity_us);
    w_bytes(&w, p->ek, s->kem->pk_len);
    if (!kem_only) w_bytes(&w, p->vk, s->sig->pk_len);
    uint8_t sig[PQAKE_MAX_SIG];
    size_t sl = 0;
    if (s->sig->sign(s->sig, sig, &sl, p->cert, w.len, ta->sk)) return PQAKE_ERR_SIG;
    w_u16(&w, (uint16_t)sl);
    w_bytes(&w, sig, sl);
    if (w.err) return PQAKE_ERR_INTERNAL;
    p->cert_len = w.len;
    cert_fp(s, p->cert_fp, p->cert, p->cert_len);
    memcpy(p->ta_vk, ta->vk, s->sig->pk_len);
    return PQAKE_OK;
}

int pqake_party_add_peer(pqake_party *p, const pqake_party *peer) {
    if (p->npeers >= PQAKE_MAX_PEERS) return PQAKE_ERR_PARAM;
    pqake_peer *e = &p->peers[p->npeers++];
    memcpy(e->id, peer->id, PQAKE_ID_LEN);
    memcpy(e->fp, peer->cert_fp, PQAKE_FP_LEN);
    memcpy(e->cert, peer->cert, peer->cert_len);
    e->cert_len = peer->cert_len;
    return PQAKE_OK;
}

static const pqake_peer *peer_by_id(const pqake_party *p, const uint8_t *id) {
    for (size_t i = 0; i < p->npeers; i++)
        if (!memcmp(p->peers[i].id, id, PQAKE_ID_LEN)) return &p->peers[i];
    return NULL;
}
static const pqake_peer *peer_by_fp(const pqake_party *p, const uint8_t *fp) {
    for (size_t i = 0; i < p->npeers; i++)
        if (!memcmp(p->peers[i].fp, fp, PQAKE_FP_LEN)) return &p->peers[i];
    return NULL;
}

/* Resolve and validate the peer certificate carried in a message (full or cached mode).
 * Full mode: TA signature is verified (1 signature verification).
 * Cached mode: the certificate was validated when loaded at registration; only lookup. */
static int resolve_cert(pqake_session *s, rbuf *r, uint8_t flags, uint8_t want_role,
                        const uint8_t *claimed_id) {
    pqake_party *self = s->self;
    const pqake_suite *su = self->suite;
    const uint8_t *cert;
    size_t clen;
    int cached = flags & PQAKE_FLAG_CACHED_CERT;
    if (cached) {
        const uint8_t *fp = r_take(r, PQAKE_FP_LEN);
        if (!fp) return PQAKE_ERR_PARSE;
        const pqake_peer *pe = peer_by_fp(self, fp);
        if (!pe) return PQAKE_ERR_CERT;
        cert = pe->cert;
        clen = pe->cert_len;
    } else {
        clen = r_u16(r);
        cert = r_take(r, clen);
        if (!cert) return PQAKE_ERR_PARSE;
    }
    pqake_cert_view v;
    if (pqake_cert_parse(su, cert, clen, &v)) return PQAKE_ERR_CERT;
    if (v.role != want_role) return PQAKE_ERR_CERT;
    if (memcmp(v.id, claimed_id, PQAKE_ID_LEN)) return PQAKE_ERR_IDENTITY;
    if (v.not_after_us < pqake_party_now(self)) return PQAKE_ERR_CERT;
    if (!v.vk && !(flags & PQAKE_FLAG_KEMAUTH)) return PQAKE_ERR_CERT; /* KEM-only cert, signed mode */
    if (!cached) {
        int bad;
        TIMED(&s->log, OP_SIG_VERIFY, clen,
              bad = su->sig->verify(su->sig, cert, v.tbs_len, v.ta_sig, v.ta_sig_len, self->ta_vk));
        if (bad) return PQAKE_ERR_CERT;
    }
    memcpy(s->peer_ek, v.ek, su->kem->pk_len);
    if (v.vk) memcpy(s->peer_vk, v.vk, su->sig->pk_len);
    return PQAKE_OK;
}

static void write_cert_block(wbuf *w, const pqake_party *p, uint8_t flags) {
    if (flags & PQAKE_FLAG_CACHED_CERT) {
        w_bytes(w, p->cert_fp, PQAKE_FP_LEN);
    } else {
        w_u16(w, (uint16_t)p->cert_len);
        w_bytes(w, p->cert, p->cert_len);
    }
}

/* ------------------------------------------------------------ session */
void pqake_session_init(pqake_session *s, pqake_party *self, uint8_t flags) {
    memset(s, 0, sizeof *s);
    s->self = self;
    s->flags = flags;
    s->state = ST_IDLE;
}
static void erase_shared_secrets(pqake_session *s) {
    wipe(s->ss1, sizeof s->ss1);
    wipe(s->ss2, sizeof s->ss2);
    wipe(s->ss3, sizeof s->ss3);
    wipe(s->eph_dk, sizeof s->eph_dk);
    s->secrets_erased = 1;
}
void pqake_session_wipe(pqake_session *s) { wipe(s, sizeof *s); }

int pqake_peek(const uint8_t *msg, size_t len, uint8_t *type, uint8_t *suite_id) {
    if (len < 2) return PQAKE_ERR_PARSE;
    *type = msg[0];
    *suite_id = msg[1];
    return PQAKE_OK;
}

static const char L_M1[] = "PQAKE-v1-M1", L_M2[] = "PQAKE-v1-M2", L_SK[] = "PQAKE-v1-SK",
                  L_M3[] = "PQAKE-v1-M3", L_KA[] = "PQAKE-v1-KA-SK", L_R1[] = "PQAKE-v1-R1",
                  L_RSK[] = "PQAKE-v1-RES-SK";

/* signing input = label || extra1 || extra2 || body */
static size_t build_tbs(uint8_t *out, size_t cap, const char *label, const uint8_t *e1, size_t e1l,
                        const uint8_t *e2, size_t e2l, const uint8_t *body, size_t bl) {
    size_t ll = strlen(label), n = ll + e1l + e2l + bl;
    if (n > cap) return 0;
    memcpy(out, label, ll);
    if (e1l) memcpy(out + ll, e1, e1l);
    if (e2l) memcpy(out + ll + e1l, e2, e2l);
    memcpy(out + ll + e1l + e2l, body, bl);
    return n;
}

/* ===================================================================== handshake core (v2)
 * Two authentication modes share one message flow:
 *   signed  (default, as in the architecture figure): sigma1 / sigma2 = Falcon signatures
 *   KEMAUTH (PQAKE_FLAG_KEMAUTH): no online signatures. ss1 = Encaps(ek_G) authenticates the GCS
 *            (only dk_G decapsulates), ss2 = Encaps(ek_U) authenticates the UAV; M2 carries an
 *            explicit GCS key-confirmation tag, M3 the UAV key confirmation. With EPHEMERAL a third
 *            secret ss3 = Encaps(epk_U) gives forward secrecy.
 * Key schedule: SK = KDF(label || secrets || N_U || N_G || ID_U || ID_G || TH)
 *   -> K_conf | K_u2g | K_g2u | SID ; a second, domain-separated block (suffix 0x02) gives
 *      K_gconf | RMS (only when needed: KEMAUTH, tickets, resumption).                        */

static const uint8_t ZERO32[32] = {0};
/* NOTH ablation: the transcript hash is replaced by zeros everywhere it is used */
static const uint8_t *th_used(const pqake_session *s) {
    return (s->flags & PQAKE_FLAG_NOTH) ? ZERO32 : s->th;
}
static int needs_ext_keys(const pqake_session *s) {
    return (s->flags & (PQAKE_FLAG_KEMAUTH | PQAKE_FLAG_TICKET)) || s->resumption;
}

static void derive_keys(pqake_session *s, const char *label, const uint8_t *sec, size_t secl,
                        const uint8_t *id_u, const uint8_t *id_g) {
    const pqake_suite *su = s->self->suite;
    uint8_t in[512], out[64];
    size_t n = 0, ll = strlen(label);
    memcpy(in + n, label, ll); n += ll;
    memcpy(in + n, sec, secl); n += secl;
    memcpy(in + n, s->n_u, PQAKE_NONCE_LEN); n += PQAKE_NONCE_LEN;
    memcpy(in + n, s->n_g, PQAKE_NONCE_LEN); n += PQAKE_NONCE_LEN;
    memcpy(in + n, id_u, PQAKE_ID_LEN); n += PQAKE_ID_LEN;
    memcpy(in + n, id_g, PQAKE_ID_LEN); n += PQAKE_ID_LEN;
    memcpy(in + n, th_used(s), PQAKE_HASH_LEN); n += PQAKE_HASH_LEN;
    TIMED(&s->log, OP_KDF, n, su->sym->kdf64(out, in, n));
    memcpy(s->k_conf, out, 16);
    memcpy(s->k_u2g, out + 16, 16);
    memcpy(s->k_g2u, out + 32, 16);
    memcpy(s->sid, out + 48, 16);
    if (needs_ext_keys(s)) {
        in[n] = 0x02;
        TIMED(&s->log, OP_KDF, n + 1, su->sym->kdf64(out, in, n + 1));
        memcpy(s->k_gconf, out, 16);
        memcpy(s->rms, out + 16, 16);
    }
    wipe(in, sizeof in);
    wipe(out, sizeof out);
}

/* concatenated KEM secrets of the full handshake */
static size_t collect_ss(const pqake_session *s, uint8_t *buf) {
    size_t l = s->self->suite->kem->ss_len, n = 0;
    memcpy(buf + n, s->ss1, l); n += l;
    memcpy(buf + n, s->ss2, l); n += l;
    if ((s->flags & PQAKE_FLAG_KEMAUTH) && (s->flags & PQAKE_FLAG_EPHEMERAL)) {
        memcpy(buf + n, s->ss3, l); n += l;
    }
    return n;
}

static void m3_conf_nonce(pqake_session *s, uint8_t conf[16], uint8_t nonce[16]) {
    const pqake_suite *su = s->self->suite;
    uint8_t in[64], h[32];
    size_t n = sizeof L_M3 - 1;
    memcpy(in, L_M3, n);
    memcpy(in + n, th_used(s), PQAKE_HASH_LEN);
    n += PQAKE_HASH_LEN;
    TIMED(&s->log, OP_HASH, n, su->sym->hash32(h, in, n));
    memcpy(conf, h, 16);
    memcpy(nonce, h + 16, 16);
}

/* GCS key-confirmation tag = AEAD_{K_gconf}(empty; AD = TH), nonce = SID (unique per session) */
static int gcs_tag(pqake_session *s, uint8_t tag[16], const uint8_t *check) {
    const pqake_suite *su = s->self->suite;
    int bad;
    if (!check) {
        size_t cl = 0;
        TIMED(&s->log, OP_AEAD_ENC, PQAKE_HASH_LEN,
              bad = su->sym->aead_enc(tag, &cl, NULL, 0, th_used(s), PQAKE_HASH_LEN, s->sid, s->k_gconf));
        return bad || cl != 16 ? PQAKE_ERR_AEAD : PQAKE_OK;
    }
    uint8_t dummy[16];
    size_t pl = 0;
    TIMED(&s->log, OP_AEAD_DEC, PQAKE_HASH_LEN + 16,
          bad = su->sym->aead_dec(dummy, &pl, check, 16, th_used(s), PQAKE_HASH_LEN, s->sid, s->k_gconf));
    return bad || pl != 0 ? PQAKE_ERR_CONF : PQAKE_OK;
}

static int policy_check(const pqake_party *g, uint8_t flags, int resumption) {
    if (flags & ~PQAKE_FLAGS_KNOWN) return PQAKE_ERR_PARSE;
    if ((flags & PQAKE_FLAG_NOTH) && !g->allow_ablation) return PQAKE_ERR_POLICY;
    uint8_t req = g->require_flags, forb = g->forbid_flags;
    if (resumption) { req &= PQAKE_FLAG_EPHEMERAL; forb &= PQAKE_FLAG_EPHEMERAL; }
    if ((flags & req) != req) return PQAKE_ERR_POLICY;
    if (flags & forb) return PQAKE_ERR_POLICY;
    return PQAKE_OK;
}

static int fail(pqake_session *s, int e) {
    s->state = ST_FAILED;
    erase_shared_secrets(s);
    return e;
}

/* M3 = 0x03 | suite | ID_U | AEAD_{K_conf}(conf || ts3) */
static int build_m3(pqake_session *s, const uint8_t *id_g, uint8_t *out, size_t *outlen) {
    pqake_party *u = s->self;
    const pqake_suite *su = u->suite;
    uint8_t conf[16], nonce[16], pt[24], ad[2 + 2 * PQAKE_ID_LEN];
    m3_conf_nonce(s, conf, nonce);
    memcpy(pt, conf, 16);
    put_u64(pt + 16, pqake_party_now(u));
    wbuf w = {out, 0, *outlen, 0};
    w_u8(&w, PQAKE_MSG_M3);
    w_u8(&w, su->id);
    w_bytes(&w, u->id, PQAKE_ID_LEN);
    memcpy(ad, out, 2);
    memcpy(ad + 2, u->id, PQAKE_ID_LEN);
    memcpy(ad + 2 + PQAKE_ID_LEN, id_g, PQAKE_ID_LEN);
    if (w.err || w.len + sizeof pt + PQAKE_TAG_LEN > w.cap) return PQAKE_ERR_PARAM;
    size_t cl = 0;
    int bad;
    TIMED(&s->log, OP_AEAD_ENC, sizeof pt + sizeof ad,
          bad = su->sym->aead_enc(out + w.len, &cl, pt, sizeof pt, ad, sizeof ad, nonce, s->k_conf));
    if (bad) return PQAKE_ERR_AEAD;
    *outlen = w.len + cl;
    return PQAKE_OK;
}

static void th_compute(pqake_session *s, const uint8_t *m2, size_t m2len) {
    const pqake_suite *su = s->self->suite;
    static __thread uint8_t tr[PQAKE_HASH_LEN + PQAKE_MAX_MSG];
    memcpy(tr, s->m1_hash, PQAKE_HASH_LEN);
    memcpy(tr + PQAKE_HASH_LEN, m2, m2len);
    TIMED(&s->log, OP_HASH, PQAKE_HASH_LEN + m2len, su->sym->hash32(s->th, tr, PQAKE_HASH_LEN + m2len));
}

/* ---------------------------------------------------- Step 2: UAV builds M1 */
int pqake_uav_build_m1(pqake_session *s, const uint8_t gcs_id[8], uint8_t *out, size_t *outlen) {
    pqake_party *u = s->self;
    const pqake_suite *su = u->suite;
    if (u->role != 'U' || s->state != ST_IDLE) return PQAKE_ERR_STATE;
    if (s->flags & ~PQAKE_FLAGS_KNOWN) return PQAKE_ERR_PARAM;
    const pqake_peer *g = peer_by_id(u, gcs_id);
    if (!g) return PQAKE_ERR_CERT; /* Cert_G (with ek_GCS) is loaded at registration */
    pqake_cert_view gv;
    if (pqake_cert_parse(su, g->cert, g->cert_len, &gv)) return PQAKE_ERR_CERT;
    memcpy(s->peer_id, gcs_id, PQAKE_ID_LEN);

    wbuf w = {out, 0, *outlen, 0};
    w_u8(&w, PQAKE_MSG_M1);
    w_u8(&w, su->id);
    w_u8(&w, s->flags);
    w_bytes(&w, u->id, PQAKE_ID_LEN);
    /* ML-KEM.Encaps(ek_GCS) -> (ct1, ss1) */
    uint8_t ct1[PQAKE_MAX_CT];
    int bad;
    TIMED(&s->log, OP_KEM_ENCAPS, 0, bad = su->kem->encaps(su->kem, ct1, s->ss1, gv.ek));
    if (bad) return PQAKE_ERR_KEM;
    w_bytes(&w, ct1, su->kem->ct_len);
    if (s->flags & PQAKE_FLAG_EPHEMERAL) { /* forward-secret variant */
        uint8_t epk[PQAKE_MAX_PK];
        TIMED(&s->log, OP_KEM_KEYGEN, 0, bad = su->kem->keypair(su->kem, epk, s->eph_dk));
        if (bad) return PQAKE_ERR_KEM;
        w_bytes(&w, epk, su->kem->pk_len);
    }
    rng(&s->log, s->n_u, PQAKE_NONCE_LEN);
    w_bytes(&w, s->n_u, PQAKE_NONCE_LEN);
    w_u64(&w, pqake_party_now(u));
    write_cert_block(&w, u, s->flags);
    if (w.err) return PQAKE_ERR_PARAM;
    if (!(s->flags & PQAKE_FLAG_KEMAUTH)) {
        /* Falcon.Sign over M1 fields -> sigma1 */
        static __thread uint8_t tbs[PQAKE_MAX_MSG];
        size_t tl = build_tbs(tbs, sizeof tbs, L_M1, gcs_id, PQAKE_ID_LEN, NULL, 0, out, w.len);
        uint8_t sig[PQAKE_MAX_SIG];
        size_t sl = 0;
        TIMED(&s->log, OP_SIG_SIGN, tl, bad = su->sig->sign(su->sig, sig, &sl, tbs, tl, u->sk));
        if (bad || !tl) return PQAKE_ERR_SIG;
        w_u16(&w, (uint16_t)sl);
        w_bytes(&w, sig, sl);
        if (w.err) return PQAKE_ERR_PARAM;
    }
    TIMED(&s->log, OP_HASH, w.len, su->sym->hash32(s->m1_hash, out, w.len));
    *outlen = w.len;
    s->state = ST_U_SENT_M1;
    return PQAKE_OK;
}

/* ------------------------------------ Step 3: GCS verifies M1 and builds M2 */
int pqake_gcs_process_m1(pqake_session *s, const uint8_t *m1, size_t m1len, uint8_t *out,
                         size_t *outlen) {
    pqake_party *g = s->self;
    const pqake_suite *su = g->suite;
    if (g->role != 'G' || s->state != ST_IDLE) return PQAKE_ERR_STATE;
    rbuf r = {m1, m1len, 0, 0};
    if (r_u8(&r) != PQAKE_MSG_M1 || r_u8(&r) != su->id) return PQAKE_ERR_PARSE;
    s->flags = r_u8(&r);
    int e = policy_check(g, s->flags, 0);
    if (e) return e;
    const int kemauth = s->flags & PQAKE_FLAG_KEMAUTH, eph = s->flags & PQAKE_FLAG_EPHEMERAL;
    const uint8_t *id_u = r_take(&r, PQAKE_ID_LEN);
    const uint8_t *ct1 = r_take(&r, su->kem->ct_len);
    const uint8_t *epk = eph ? r_take(&r, su->kem->pk_len) : NULL;
    const uint8_t *n_u = r_take(&r, PQAKE_NONCE_LEN);
    uint64_t ts1 = r_u64(&r);
    if (r.err) return PQAKE_ERR_PARSE;
    if (!fresh(g, ts1)) return PQAKE_ERR_STALE;
    if (replay_seen(g, id_u, n_u)) return PQAKE_ERR_REPLAY;
    e = resolve_cert(s, &r, s->flags, 'U', id_u);
    if (e) return e;
    size_t body_len = r.off;
    int bad;
    static __thread uint8_t tbs[PQAKE_MAX_MSG];
    if (!kemauth) {
        uint16_t sl = r_u16(&r);
        const uint8_t *sig = r_take(&r, sl);
        if (r.err || r.off != m1len) return PQAKE_ERR_PARSE;
        size_t tl = build_tbs(tbs, sizeof tbs, L_M1, g->id, PQAKE_ID_LEN, NULL, 0, m1, body_len);
        TIMED(&s->log, OP_SIG_VERIFY, tl, bad = su->sig->verify(su->sig, tbs, tl, sig, sl, s->peer_vk));
        if (bad || !tl) return PQAKE_ERR_SIG;
    } else if (r.off != m1len) {
        return PQAKE_ERR_PARSE;
    }
    replay_add(g, id_u, n_u, ts1);
    memcpy(s->peer_id, id_u, PQAKE_ID_LEN);
    memcpy(s->n_u, n_u, PQAKE_NONCE_LEN);
    /* ML-KEM.Decaps(dk_GCS, ct1) -> ss1 */
    TIMED(&s->log, OP_KEM_DECAPS, 0, bad = su->kem->decaps(su->kem, s->ss1, ct1, g->dk));
    if (bad) return PQAKE_ERR_KEM;
    TIMED(&s->log, OP_HASH, m1len, su->sym->hash32(s->m1_hash, m1, m1len));

    wbuf w = {out, 0, *outlen, 0};
    w_u8(&w, PQAKE_MSG_M2);
    w_u8(&w, su->id);
    w_u8(&w, s->flags);
    w_bytes(&w, g->id, PQAKE_ID_LEN);
    /* ct2: to ek_U (authenticates the UAV); signed+EPH mode encapsulates to the ephemeral ek */
    uint8_t ct[PQAKE_MAX_CT];
    const uint8_t *target2 = (!kemauth && eph) ? epk : s->peer_ek;
    TIMED(&s->log, OP_KEM_ENCAPS, 0, bad = su->kem->encaps(su->kem, ct, s->ss2, target2));
    if (bad) return PQAKE_ERR_KEM;
    w_bytes(&w, ct, su->kem->ct_len);
    if (kemauth && eph) { /* ct3 to the ephemeral ek: forward secrecy */
        TIMED(&s->log, OP_KEM_ENCAPS, 0, bad = su->kem->encaps(su->kem, ct, s->ss3, epk));
        if (bad) return PQAKE_ERR_KEM;
        w_bytes(&w, ct, su->kem->ct_len);
    }
    rng(&s->log, s->n_g, PQAKE_NONCE_LEN);
    w_bytes(&w, s->n_g, PQAKE_NONCE_LEN);
    w_u64(&w, pqake_party_now(g));
    write_cert_block(&w, g, s->flags);
    if (s->flags & PQAKE_FLAG_TICKET) {
        rng(&s->log, s->tid_new, PQAKE_TICKET_LEN);
        w_bytes(&w, s->tid_new, PQAKE_TICKET_LEN);
        s->has_ticket = 1;
    }
    if (w.err) return PQAKE_ERR_PARAM;
    uint8_t secs[3 * 64];
    size_t secl = collect_ss(s, secs);
    if (!kemauth) {
        /* Falcon.Sign -> sigma2 (binds H(M1)) */
        size_t tl = build_tbs(tbs, sizeof tbs, L_M2, id_u, PQAKE_ID_LEN, s->m1_hash, PQAKE_HASH_LEN,
                              out, w.len);
        uint8_t sig2[PQAKE_MAX_SIG];
        size_t sl2 = 0;
        TIMED(&s->log, OP_SIG_SIGN, tl, bad = su->sig->sign(su->sig, sig2, &sl2, tbs, tl, g->sk));
        if (bad || !tl) return PQAKE_ERR_SIG;
        w_u16(&w, (uint16_t)sl2);
        w_bytes(&w, sig2, sl2);
        if (w.err) return PQAKE_ERR_PARAM;
        th_compute(s, out, w.len); /* TH = H(H(M1) || M2) */
        derive_keys(s, L_SK, secs, secl, id_u, g->id);
    } else {
        th_compute(s, out, w.len); /* TH = H(H(M1) || M2 body) */
        derive_keys(s, L_KA, secs, secl, id_u, g->id);
        uint8_t tag[16];
        if (gcs_tag(s, tag, NULL)) return PQAKE_ERR_AEAD;
        w_bytes(&w, tag, 16);
        if (w.err) return PQAKE_ERR_PARAM;
    }
    wipe(secs, sizeof secs);
    *outlen = w.len;
    s->state = ST_G_SENT_M2;
    return PQAKE_OK;
}

/* ------------------------------------ Step 4: UAV verifies M2 and builds M3 */
int pqake_uav_process_m2(pqake_session *s, const uint8_t *m2, size_t m2len, uint8_t *out,
                         size_t *outlen) {
    pqake_party *u = s->self;
    const pqake_suite *su = u->suite;
    if (s->state != ST_U_SENT_M1 || s->resumption) return PQAKE_ERR_STATE;
    const int kemauth = s->flags & PQAKE_FLAG_KEMAUTH, eph = s->flags & PQAKE_FLAG_EPHEMERAL;
    rbuf r = {m2, m2len, 0, 0};
    if (r_u8(&r) != PQAKE_MSG_M2 || r_u8(&r) != su->id) return PQAKE_ERR_PARSE;
    if (r_u8(&r) != s->flags) return PQAKE_ERR_PARSE; /* downgrade protection: flags echoed + bound */
    const uint8_t *id_g = r_take(&r, PQAKE_ID_LEN);
    const uint8_t *ct2 = r_take(&r, su->kem->ct_len);
    const uint8_t *ct3 = (kemauth && eph) ? r_take(&r, su->kem->ct_len) : NULL;
    const uint8_t *n_g = r_take(&r, PQAKE_NONCE_LEN);
    uint64_t ts2 = r_u64(&r);
    if (r.err) return PQAKE_ERR_PARSE;
    if (memcmp(id_g, s->peer_id, PQAKE_ID_LEN)) return PQAKE_ERR_IDENTITY;
    if (!fresh(u, ts2)) return PQAKE_ERR_STALE;
    if (replay_seen(u, id_g, n_g)) return PQAKE_ERR_REPLAY;
    int e = resolve_cert(s, &r, s->flags, 'G', id_g);
    if (e) return e;
    const uint8_t *tid = (s->flags & PQAKE_FLAG_TICKET) ? r_take(&r, PQAKE_TICKET_LEN) : NULL;
    size_t body_len = r.off;
    int bad;
    const uint8_t *tag = NULL;
    if (!kemauth) {
        uint16_t sl = r_u16(&r);
        const uint8_t *sig = r_take(&r, sl);
        if (r.err || r.off != m2len) return PQAKE_ERR_PARSE;
        static __thread uint8_t tbs[PQAKE_MAX_MSG];
        size_t tl = build_tbs(tbs, sizeof tbs, L_M2, u->id, PQAKE_ID_LEN, s->m1_hash, PQAKE_HASH_LEN,
                              m2, body_len);
        TIMED(&s->log, OP_SIG_VERIFY, tl, bad = su->sig->verify(su->sig, tbs, tl, sig, sl, s->peer_vk));
        if (bad || !tl) return PQAKE_ERR_SIG;
    } else {
        tag = r_take(&r, 16);
        if (r.err || r.off != m2len) return PQAKE_ERR_PARSE;
    }
    memcpy(s->n_g, n_g, PQAKE_NONCE_LEN);
    /* ML-KEM.Decaps -> ss2 (dk_U, or the ephemeral dk in signed+EPH mode) [, ss3] */
    const uint8_t *dk2 = (!kemauth && eph) ? s->eph_dk : u->dk;
    TIMED(&s->log, OP_KEM_DECAPS, 0, bad = su->kem->decaps(su->kem, s->ss2, ct2, dk2));
    if (bad) return PQAKE_ERR_KEM;
    if (ct3) {
        TIMED(&s->log, OP_KEM_DECAPS, 0, bad = su->kem->decaps(su->kem, s->ss3, ct3, s->eph_dk));
        if (bad) return PQAKE_ERR_KEM;
    }
    th_compute(s, m2, kemauth ? body_len : m2len);
    uint8_t secs[3 * 64];
    size_t secl = collect_ss(s, secs);
    derive_keys(s, kemauth ? L_KA : L_SK, secs, secl, u->id, id_g);
    wipe(secs, sizeof secs);
    if (kemauth && gcs_tag(s, NULL, tag)) return fail(s, PQAKE_ERR_CONF); /* GCS not authenticated */
    replay_add(u, id_g, n_g, ts2);
    if (tid) { memcpy(s->tid_new, tid, PQAKE_TICKET_LEN); s->has_ticket = 1; }
    e = build_m3(s, id_g, out, outlen);
    if (e) return fail(s, e);
    erase_shared_secrets(s); /* UAV side: session usable; erase ss1, ss2 (, ss3) */
    s->state = ST_ESTABLISHED;
    return PQAKE_OK;
}

static void ticket_store(pqake_party *g, const pqake_session *s) {
    size_t i = g->ticket_next++ % PQAKE_MAX_TICKETS;
    memcpy(g->tickets[i].tid, s->tid_new, PQAKE_TICKET_LEN);
    memcpy(g->tickets[i].id, s->peer_id, PQAKE_ID_LEN);
    memcpy(g->tickets[i].rms, s->rms, PQAKE_KEY_LEN);
    g->tickets[i].expiry_us = pqake_party_now(g) + g->ticket_lifetime_us;
    g->tickets[i].used = 0;
    g->tickets[i].valid = 1;
}

/* ------------------------------------ Step 5: GCS key confirmation */
int pqake_gcs_process_m3(pqake_session *s, const uint8_t *m3, size_t m3len) {
    pqake_party *g = s->self;
    const pqake_suite *su = g->suite;
    if (s->state != ST_G_SENT_M2) return PQAKE_ERR_STATE;
    rbuf r = {m3, m3len, 0, 0};
    if (r_u8(&r) != PQAKE_MSG_M3 || r_u8(&r) != su->id) return PQAKE_ERR_PARSE;
    const uint8_t *id_u = r_take(&r, PQAKE_ID_LEN);
    if (r.err || memcmp(id_u, s->peer_id, PQAKE_ID_LEN)) return PQAKE_ERR_IDENTITY;
    size_t cl = m3len - r.off;
    if (cl != 24 + PQAKE_TAG_LEN) return PQAKE_ERR_PARSE;
    uint8_t conf[16], nonce[16], pt[64], ad[2 + 2 * PQAKE_ID_LEN];
    m3_conf_nonce(s, conf, nonce);
    memcpy(ad, m3, 2);
    memcpy(ad + 2, id_u, PQAKE_ID_LEN);
    memcpy(ad + 2 + PQAKE_ID_LEN, g->id, PQAKE_ID_LEN);
    size_t pl = 0;
    int bad;
    TIMED(&s->log, OP_AEAD_DEC, cl + sizeof ad,
          bad = su->sym->aead_dec(pt, &pl, m3 + r.off, cl, ad, sizeof ad, nonce, s->k_conf));
    if (bad) return fail(s, PQAKE_ERR_AEAD);
    if (pl != 24 || !ct_eq(pt, conf, 16)) return fail(s, PQAKE_ERR_CONF);
    if (!fresh(g, get_u64(pt + 16))) return fail(s, PQAKE_ERR_STALE);
    if (s->has_ticket) ticket_store(g, s); /* ticket becomes usable only after key confirmation */
    erase_shared_secrets(s);
    wipe(s->rms, sizeof s->rms);
    s->state = ST_ESTABLISHED;
    return PQAKE_OK;
}

/* ===================================================================== PSK resumption */
int pqake_session_export_ticket(const pqake_session *s, pqake_ticket *t) {
    if (s->self->role != 'U' || s->state != ST_ESTABLISHED || !s->has_ticket) return PQAKE_ERR_STATE;
    memset(t, 0, sizeof *t);
    t->valid = 1;
    t->suite_id = s->self->suite->id;
    memcpy(t->gcs_id, s->peer_id, PQAKE_ID_LEN);
    memcpy(t->tid, s->tid_new, PQAKE_TICKET_LEN);
    memcpy(t->rms, s->rms, PQAKE_KEY_LEN);
    t->expiry_us = pqake_party_now(s->self) + s->self->ticket_lifetime_us;
    return PQAKE_OK;
}

static void r1_keys(pqake_session *s, const uint8_t rms[16], const uint8_t tid[16], uint8_t k1[16],
                    uint8_t n1[16]) {
    const pqake_suite *su = s->self->suite;
    uint8_t in[64], out[64];
    size_t n = sizeof L_R1 - 1;
    memcpy(in, L_R1, n);
    memcpy(in + n, rms, 16); n += 16;
    memcpy(in + n, tid, 16); n += 16;
    TIMED(&s->log, OP_KDF, n, su->sym->kdf64(out, in, n));
    memcpy(k1, out, 16);
    memcpy(n1, out + 16, 16);
    wipe(in, sizeof in);
    wipe(out, sizeof out);
}

int pqake_uav_build_r1(pqake_session *s, const pqake_ticket *t, uint8_t *out, size_t *outlen) {
    pqake_party *u = s->self;
    const pqake_suite *su = u->suite;
    if (u->role != 'U' || s->state != ST_IDLE) return PQAKE_ERR_STATE;
    if (!t || !t->valid || t->suite_id != su->id) return PQAKE_ERR_TICKET;
    if (t->expiry_us < pqake_party_now(u)) return PQAKE_ERR_TICKET;
    s->flags &= (PQAKE_FLAG_EPHEMERAL | PQAKE_FLAG_NOTH);
    s->resumption = 1;
    s->ticket_in = *t;
    memcpy(s->peer_id, t->gcs_id, PQAKE_ID_LEN);
    wbuf w = {out, 0, *outlen, 0};
    w_u8(&w, PQAKE_MSG_R1);
    w_u8(&w, su->id);
    w_u8(&w, s->flags);
    w_bytes(&w, u->id, PQAKE_ID_LEN);
    w_bytes(&w, t->tid, PQAKE_TICKET_LEN);
    rng(&s->log, s->n_u, PQAKE_NONCE_LEN);
    w_bytes(&w, s->n_u, PQAKE_NONCE_LEN);
    w_u64(&w, pqake_party_now(u));
    int bad;
    if (s->flags & PQAKE_FLAG_EPHEMERAL) {
        uint8_t epk[PQAKE_MAX_PK];
        TIMED(&s->log, OP_KEM_KEYGEN, 0, bad = su->kem->keypair(su->kem, epk, s->eph_dk));
        if (bad) return PQAKE_ERR_KEM;
        w_bytes(&w, epk, su->kem->pk_len);
    }
    if (w.err || w.len + 16 > w.cap) return PQAKE_ERR_PARAM;
    uint8_t k1[16], n1[16];
    r1_keys(s, t->rms, t->tid, k1, n1);
    size_t cl = 0;
    TIMED(&s->log, OP_AEAD_ENC, w.len, bad = su->sym->aead_enc(out + w.len, &cl, NULL, 0, out, w.len, n1, k1));
    wipe(k1, 16);
    if (bad || cl != 16) return PQAKE_ERR_AEAD;
    w.len += 16;
    TIMED(&s->log, OP_HASH, w.len, su->sym->hash32(s->m1_hash, out, w.len));
    *outlen = w.len;
    s->state = ST_U_SENT_M1;
    return PQAKE_OK;
}

int pqake_gcs_process_r1(pqake_session *s, const uint8_t *r1, size_t r1len, uint8_t *out,
                         size_t *outlen) {
    pqake_party *g = s->self;
    const pqake_suite *su = g->suite;
    if (g->role != 'G' || s->state != ST_IDLE) return PQAKE_ERR_STATE;
    rbuf r = {r1, r1len, 0, 0};
    if (r_u8(&r) != PQAKE_MSG_R1 || r_u8(&r) != su->id) return PQAKE_ERR_PARSE;
    s->flags = r_u8(&r);
    if (s->flags & ~(PQAKE_FLAG_EPHEMERAL | PQAKE_FLAG_NOTH)) return PQAKE_ERR_PARSE;
    int e = policy_check(g, s->flags, 1);
    if (e) return e;
    const int eph = s->flags & PQAKE_FLAG_EPHEMERAL;
    const uint8_t *id_u = r_take(&r, PQAKE_ID_LEN);
    const uint8_t *tid = r_take(&r, PQAKE_TICKET_LEN);
    const uint8_t *n_u = r_take(&r, PQAKE_NONCE_LEN);
    uint64_t ts1 = r_u64(&r);
    const uint8_t *epk = eph ? r_take(&r, su->kem->pk_len) : NULL;
    size_t body_len = r.off;
    const uint8_t *tag1 = r_take(&r, 16);
    if (r.err || r.off != r1len) return PQAKE_ERR_PARSE;
    if (!fresh(g, ts1)) return PQAKE_ERR_STALE;
    if (replay_seen(g, id_u, n_u)) return PQAKE_ERR_REPLAY;
    uint64_t now = pqake_party_now(g);
    size_t k;
    for (k = 0; k < PQAKE_MAX_TICKETS; k++)
        if (g->tickets[k].valid && !memcmp(g->tickets[k].tid, tid, PQAKE_TICKET_LEN)) break;
    if (k == PQAKE_MAX_TICKETS) return PQAKE_ERR_TICKET;
    if (g->tickets[k].used || g->tickets[k].expiry_us < now ||
        memcmp(g->tickets[k].id, id_u, PQAKE_ID_LEN))
        return PQAKE_ERR_TICKET;
    uint8_t k1[16], n1[16], dummy[16];
    r1_keys(s, g->tickets[k].rms, tid, k1, n1);
    size_t pl = 0;
    int bad;
    TIMED(&s->log, OP_AEAD_DEC, body_len + 16,
          bad = su->sym->aead_dec(dummy, &pl, tag1, 16, r1, body_len, n1, k1));
    wipe(k1, 16);
    if (bad || pl != 0) return PQAKE_ERR_AEAD;
    /* authenticated: consume the ticket (single use) */
    uint8_t secs[16 + 64];
    memcpy(secs, g->tickets[k].rms, 16);
    g->tickets[k].used = 1;
    wipe(g->tickets[k].rms, 16);
    replay_add(g, id_u, n_u, ts1);
    s->resumption = 1;
    memcpy(s->peer_id, id_u, PQAKE_ID_LEN);
    memcpy(s->n_u, n_u, PQAKE_NONCE_LEN);
    TIMED(&s->log, OP_HASH, r1len, su->sym->hash32(s->m1_hash, r1, r1len));
    wbuf w = {out, 0, *outlen, 0};
    w_u8(&w, PQAKE_MSG_R2);
    w_u8(&w, su->id);
    w_u8(&w, s->flags);
    w_bytes(&w, g->id, PQAKE_ID_LEN);
    rng(&s->log, s->n_g, PQAKE_NONCE_LEN);
    w_bytes(&w, s->n_g, PQAKE_NONCE_LEN);
    w_u64(&w, now);
    size_t secl = 16;
    if (eph) {
        uint8_t ct[PQAKE_MAX_CT];
        TIMED(&s->log, OP_KEM_ENCAPS, 0, bad = su->kem->encaps(su->kem, ct, s->ss1, epk));
        if (bad) { wipe(secs, sizeof secs); return PQAKE_ERR_KEM; }
        w_bytes(&w, ct, su->kem->ct_len);
        memcpy(secs + 16, s->ss1, su->kem->ss_len);
        secl += su->kem->ss_len;
    }
    rng(&s->log, s->tid_new, PQAKE_TICKET_LEN);
    w_bytes(&w, s->tid_new, PQAKE_TICKET_LEN);
    s->has_ticket = 1;
    if (w.err) { wipe(secs, sizeof secs); return PQAKE_ERR_PARAM; }
    th_compute(s, out, w.len);
    derive_keys(s, L_RSK, secs, secl, id_u, g->id);
    wipe(secs, sizeof secs);
    uint8_t tag[16];
    if (gcs_tag(s, tag, NULL)) return PQAKE_ERR_AEAD;
    w_bytes(&w, tag, 16);
    if (w.err) return PQAKE_ERR_PARAM;
    *outlen = w.len;
    s->state = ST_G_SENT_M2;
    return PQAKE_OK;
}

int pqake_uav_process_r2(pqake_session *s, const uint8_t *r2, size_t r2len, uint8_t *out,
                         size_t *outlen) {
    pqake_party *u = s->self;
    const pqake_suite *su = u->suite;
    if (s->state != ST_U_SENT_M1 || !s->resumption) return PQAKE_ERR_STATE;
    const int eph = s->flags & PQAKE_FLAG_EPHEMERAL;
    rbuf r = {r2, r2len, 0, 0};
    if (r_u8(&r) != PQAKE_MSG_R2 || r_u8(&r) != su->id) return PQAKE_ERR_PARSE;
    if (r_u8(&r) != s->flags) return PQAKE_ERR_PARSE;
    const uint8_t *id_g = r_take(&r, PQAKE_ID_LEN);
    const uint8_t *n_g = r_take(&r, PQAKE_NONCE_LEN);
    uint64_t ts2 = r_u64(&r);
    const uint8_t *ct = eph ? r_take(&r, su->kem->ct_len) : NULL;
    const uint8_t *tid = r_take(&r, PQAKE_TICKET_LEN);
    size_t body_len = r.off;
    const uint8_t *tag = r_take(&r, 16);
    if (r.err || r.off != r2len) return PQAKE_ERR_PARSE;
    if (memcmp(id_g, s->peer_id, PQAKE_ID_LEN)) return PQAKE_ERR_IDENTITY;
    if (!fresh(u, ts2)) return PQAKE_ERR_STALE;
    if (replay_seen(u, id_g, n_g)) return PQAKE_ERR_REPLAY;
    memcpy(s->n_g, n_g, PQAKE_NONCE_LEN);
    uint8_t secs[16 + 64];
    size_t secl = 16;
    memcpy(secs, s->ticket_in.rms, 16);
    int bad;
    if (eph) {
        TIMED(&s->log, OP_KEM_DECAPS, 0, bad = su->kem->decaps(su->kem, s->ss1, ct, s->eph_dk));
        if (bad) { wipe(secs, sizeof secs); return PQAKE_ERR_KEM; }
        memcpy(secs + 16, s->ss1, su->kem->ss_len);
        secl += su->kem->ss_len;
    }
    th_compute(s, r2, body_len);
    derive_keys(s, L_RSK, secs, secl, u->id, id_g);
    wipe(secs, sizeof secs);
    if (gcs_tag(s, NULL, tag)) return fail(s, PQAKE_ERR_CONF);
    replay_add(u, id_g, n_g, ts2);
    memcpy(s->tid_new, tid, PQAKE_TICKET_LEN);
    s->has_ticket = 1;
    int e = build_m3(s, id_g, out, outlen);
    if (e) return fail(s, e);
    erase_shared_secrets(s);
    wipe(s->ticket_in.rms, sizeof s->ticket_in.rms);
    s->state = ST_ESTABLISHED;
    return PQAKE_OK;
}

/* ------------------------------------ Telemetry under Ascon-AEAD128 */
static void data_nonce(const pqake_session *s, uint8_t dir, uint64_t seq, uint8_t n[16]) {
    memcpy(n, s->sid, 7);
    n[7] = dir;
    put_u64(n + 8, seq);
}
int pqake_seal(pqake_session *s, const uint8_t *pt, size_t ptlen, uint8_t *out, size_t *outlen) {
    if (s->state != ST_ESTABLISHED) return PQAKE_ERR_STATE;
    if (*outlen < ptlen + PQAKE_DATA_OVERHEAD) return PQAKE_ERR_PARAM;
    const pqake_suite *su = s->self->suite;
    uint8_t dir = s->self->role;
    const uint8_t *k = dir == 'U' ? s->k_u2g : s->k_g2u;
    uint64_t seq = ++s->tx_seq;
    out[0] = PQAKE_MSG_DATA;
    put_u64(out + 1, seq);
    uint8_t n[16];
    data_nonce(s, dir, seq, n);
    size_t cl = 0;
    int bad;
    TIMED(&s->log, OP_AEAD_ENC, ptlen + 9, bad = su->sym->aead_enc(out + 9, &cl, pt, ptlen, out, 9, n, k));
    if (bad) return PQAKE_ERR_AEAD;
    *outlen = 9 + cl;
    return PQAKE_OK;
}
int pqake_open(pqake_session *s, const uint8_t *rec, size_t reclen, uint8_t *pt, size_t *ptlen) {
    if (s->state != ST_ESTABLISHED) return PQAKE_ERR_STATE;
    if (reclen < PQAKE_DATA_OVERHEAD || rec[0] != PQAKE_MSG_DATA) return PQAKE_ERR_PARSE;
    const pqake_suite *su = s->self->suite;
    uint8_t dir = s->self->role == 'U' ? 'G' : 'U';
    const uint8_t *k = dir == 'U' ? s->k_u2g : s->k_g2u;
    uint64_t seq = get_u64(rec + 1);
    /* anti-replay: 64-entry sliding window */
    if (seq + 64 <= s->rx_seq_max) return PQAKE_ERR_REPLAY;
    uint8_t n[16];
    data_nonce(s, dir, seq, n);
    int bad;
    TIMED(&s->log, OP_AEAD_DEC, reclen, bad = su->sym->aead_dec(pt, ptlen, rec + 9, reclen - 9, rec, 9, n, k));
    if (bad) return PQAKE_ERR_AEAD;
    if (seq > s->rx_seq_max) {
        uint64_t shift = seq - s->rx_seq_max;
        s->rx_window = shift >= 64 ? 0 : s->rx_window << shift;
        s->rx_window |= 1;
        s->rx_seq_max = seq;
    } else {
        uint64_t bit = 1ull << (s->rx_seq_max - seq);
        if (s->rx_window & bit) return PQAKE_ERR_REPLAY;
        s->rx_window |= bit;
    }
    return PQAKE_OK;
}
