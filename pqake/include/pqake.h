/*
 * pqake.h — Post-Quantum Authenticated Key Exchange for UAV <-> GCS
 *
 * Implements the "Proposed PQ-AKE flow — ML-KEM + Falcon + Ascon" architecture:
 *   1. Registration by a Trusted Authority (offline): ML-KEM (ek,dk), Falcon (sk,pk), TA-signed Cert
 *   2. UAV builds M1 = {ID_U, ct1, N_U, ts1, sigma1, Cert_U}
 *   3. GCS verifies M1, builds M2 = {ID_G, ct2, N_G, ts2, sigma2, Cert_G}
 *   4. UAV verifies M2, SK = Ascon-XOF128(ss1||ss2||N_U||N_G||ID_U||ID_G||TH), builds
 *      M3 = Ascon-AEAD128_SK(conf || ts3)
 *   5. GCS decrypts M3, verifies conf and ts3; both erase ss1, ss2; telemetry under Ascon-AEAD128
 *
 * The engine is generic over (KEM, SIG, SYM) so the identical message flow can be run with
 * baseline suites (classical X25519/Ed25519/AES-GCM, ML-KEM/ML-DSA, ...) for fair comparison.
 */
#ifndef PQAKE_H
#define PQAKE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------- constants */
#define PQAKE_ID_LEN      8
#define PQAKE_NONCE_LEN   16
#define PQAKE_TS_LEN      8
#define PQAKE_HASH_LEN    32
#define PQAKE_FP_LEN      16   /* certificate fingerprint (cached-certificate mode) */
#define PQAKE_KEY_LEN     16   /* Ascon-AEAD128 / AES-128 key */
#define PQAKE_TAG_LEN     16
#define PQAKE_CONF_LEN    16
#define PQAKE_MAX_MSG     32768
#define PQAKE_MAX_CERT    12288
#define PQAKE_MAX_PK      4096
#define PQAKE_MAX_SK      8192
#define PQAKE_MAX_CT      2048
#define PQAKE_MAX_SIG     5120
#define PQAKE_MAX_PEERS   256
#define PQAKE_REPLAY_SLOTS 1024

#define PQAKE_TICKET_LEN  16
#define PQAKE_MAX_TICKETS 1024

/* message types (R1/R2 = PSK resumption; resumption reuses M3 for UAV key confirmation) */
enum { PQAKE_MSG_M1 = 1, PQAKE_MSG_M2 = 2, PQAKE_MSG_M3 = 3, PQAKE_MSG_DATA = 4,
       PQAKE_MSG_R1 = 5, PQAKE_MSG_R2 = 6 };

/* flags carried in M1 / R1 (echoed in M2 / R2 and bound by signatures or the transcript hash) */
#define PQAKE_FLAG_CACHED_CERT  0x01  /* send 16-byte certificate fingerprint instead of full Cert */
#define PQAKE_FLAG_EPHEMERAL    0x02  /* forward secrecy: UAV ships an ephemeral ML-KEM ek
                                         (full handshake) / PSK+ML-KEM (resumption)              */
#define PQAKE_FLAG_KEMAUTH      0x04  /* signature-free online authentication: implicit auth by
                                         decapsulation with long-term ML-KEM keys + explicit key
                                         confirmation MACs in both directions (KEMTLS-PDK style).
                                         Falcon is used only by the TA to sign certificates.      */
#define PQAKE_FLAG_TICKET       0x08  /* request a single-use resumption ticket in M2 / R2        */
#define PQAKE_FLAG_NOTH         0x10  /* ABLATION ONLY: drop transcript hash from KDF/confirmation.
                                         Rejected by default policy (party.allow_ablation = 0).   */
#define PQAKE_FLAGS_KNOWN       0x1F

/* error codes */
typedef enum {
    PQAKE_OK = 0,
    PQAKE_ERR_PARAM = -1,
    PQAKE_ERR_PARSE = -2,
    PQAKE_ERR_STALE = -3,     /* timestamp outside freshness window      */
    PQAKE_ERR_REPLAY = -4,    /* nonce already seen                       */
    PQAKE_ERR_CERT = -5,      /* certificate invalid / expired / unknown  */
    PQAKE_ERR_SIG = -6,       /* Falcon (or other) signature invalid      */
    PQAKE_ERR_KEM = -7,
    PQAKE_ERR_AEAD = -8,      /* AEAD authentication failure              */
    PQAKE_ERR_CONF = -9,      /* key-confirmation value mismatch          */
    PQAKE_ERR_STATE = -10,
    PQAKE_ERR_IDENTITY = -11, /* identity in message does not match cert  */
    PQAKE_ERR_INTERNAL = -12,
    PQAKE_ERR_POLICY = -13,   /* mode refused by local policy (downgrade)  */
    PQAKE_ERR_TICKET = -14    /* unknown / expired / already-used ticket  */
} pqake_err;

const char *pqake_strerror(int err);

/* ---------------------------------------------------------- operation log
 * Every cryptographic primitive invocation is recorded so that a simulator can charge the CPU
 * cost of a target platform (e.g. Cortex-M4 cycle counts) instead of host wall-clock time. */
typedef enum {
    OP_KEM_KEYGEN = 0, OP_KEM_ENCAPS, OP_KEM_DECAPS,
    OP_SIG_SIGN, OP_SIG_VERIFY,
    OP_KDF, OP_HASH, OP_AEAD_ENC, OP_AEAD_DEC,
    OP_RNG,
    OP__COUNT
} pqake_op;

const char *pqake_op_name(int op);

typedef struct {
    uint32_t count[OP__COUNT];
    uint64_t ns[OP__COUNT];       /* host wall-clock time spent in each op (ns) */
    uint64_t bytes[OP__COUNT];    /* bytes processed by symmetric ops (for c/B cost models) */
} pqake_oplog;

void pqake_oplog_reset(pqake_oplog *l);
uint64_t pqake_oplog_total_ns(const pqake_oplog *l);

/* ---------------------------------------------------------------- suites */
typedef struct pqake_kem pqake_kem;
typedef struct pqake_sig pqake_sig;
typedef struct pqake_sym pqake_sym;

struct pqake_kem {
    const char *name;
    size_t pk_len, sk_len, ct_len, ss_len;
    int (*keypair)(const pqake_kem *k, uint8_t *pk, uint8_t *sk);
    int (*encaps)(const pqake_kem *k, uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*decaps)(const pqake_kem *k, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    void *impl;
};

struct pqake_sig {
    const char *name;
    size_t pk_len, sk_len, sig_max;
    int (*keypair)(const pqake_sig *s, uint8_t *pk, uint8_t *sk);
    int (*sign)(const pqake_sig *s, uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                const uint8_t *sk);
    int (*verify)(const pqake_sig *s, const uint8_t *m, size_t mlen, const uint8_t *sig,
                  size_t siglen, const uint8_t *pk);
    void *impl;
};

struct pqake_sym {
    const char *name;
    /* KDF: 64 bytes of output from input (Ascon-XOF128 or HKDF-SHA256) */
    void (*kdf64)(uint8_t out[64], const uint8_t *in, size_t inlen);
    /* transcript hash: 32 bytes */
    void (*hash32)(uint8_t out[32], const uint8_t *in, size_t inlen);
    /* AEAD with 128-bit key, 16-byte nonce (AES-GCM uses the first 12 bytes), 16-byte tag */
    int (*aead_enc)(uint8_t *c, size_t *clen, const uint8_t *m, size_t mlen, const uint8_t *ad,
                    size_t adlen, const uint8_t nonce[16], const uint8_t key[16]);
    int (*aead_dec)(uint8_t *m, size_t *mlen, const uint8_t *c, size_t clen, const uint8_t *ad,
                    size_t adlen, const uint8_t nonce[16], const uint8_t key[16]);
};

typedef struct {
    uint8_t id;            /* suite id carried on the wire */
    const char *name;
    const pqake_kem *kem;
    const pqake_sig *sig;  /* entity signature (and TA certificate signature) */
    const pqake_sym *sym;
} pqake_suite;

/* Global init (liboqs / OpenSSL). Call once. */
int pqake_init(void);
void pqake_cleanup(void);

/* Suite registry. Names:
 *   "P-512"      ML-KEM-512  + Falcon-512   + Ascon     (proposed, NIST level 1)
 *   "P-768"      ML-KEM-768  + Falcon-512   + Ascon
 *   "P-1024"     ML-KEM-1024 + Falcon-1024  + Ascon     (NIST level 5)
 *   "P-512-AES"  ML-KEM-512  + Falcon-512   + AES-128-GCM/HKDF-SHA256 (symmetric ablation)
 *   "D-44"       ML-KEM-512  + ML-DSA-44    + Ascon     (signature ablation)
 *   "D-44-AES"   ML-KEM-512  + ML-DSA-44    + AES-GCM/HKDF (common literature baseline)
 *   "C-X25519"   X25519-DHKEM + Ed25519     + AES-128-GCM/HKDF (classical, quantum-vulnerable)
 *   "C-P256"     P-256-DHKEM  + ECDSA-P256  + AES-128-GCM/HKDF (classical)                  */
const pqake_suite *pqake_suite_by_name(const char *name);
const pqake_suite *pqake_suite_by_id(uint8_t id);
size_t pqake_suite_count(void);
const pqake_suite *pqake_suite_at(size_t i);

/* --------------------------------------------------------- certificates */
typedef struct {
    uint8_t id[PQAKE_ID_LEN];
    uint8_t role;               /* 'U' (UAV) or 'G' (GCS) */
    uint8_t suite_id;
    uint64_t not_after_us;
    const uint8_t *ek;          /* pointers into the encoded certificate */
    const uint8_t *vk;
    const uint8_t *ta_sig;
    size_t ta_sig_len;
    size_t tbs_len;             /* length of the to-be-signed prefix */
} pqake_cert_view;

int pqake_cert_parse(const pqake_suite *s, const uint8_t *cert, size_t len, pqake_cert_view *out);

/* ---------------------------------------------------------- trusted authority */
typedef struct {
    const pqake_suite *suite;
    uint8_t sk[PQAKE_MAX_SK];
    uint8_t vk[PQAKE_MAX_PK];
} pqake_ta;

int pqake_ta_init(pqake_ta *ta, const pqake_suite *suite);

/* ------------------------------------------------------------------ party */
typedef struct {
    uint8_t id[PQAKE_ID_LEN];
    uint8_t fp[PQAKE_FP_LEN];
    uint8_t cert[PQAKE_MAX_CERT];
    size_t cert_len;
} pqake_peer;

typedef uint64_t (*pqake_clock_fn)(void *ctx);           /* microseconds */
typedef void (*pqake_rng_fn)(void *ctx, uint8_t *buf, size_t len);

typedef struct {
    const pqake_suite *suite;
    uint8_t role;                       /* 'U' or 'G' */
    uint8_t id[PQAKE_ID_LEN];
    /* long-term ML-KEM key pair */
    uint8_t ek[PQAKE_MAX_PK];
    uint8_t dk[PQAKE_MAX_SK];
    /* long-term Falcon key pair */
    uint8_t vk[PQAKE_MAX_PK];
    uint8_t sk[PQAKE_MAX_SK];
    /* TA-issued certificate and TA verification key */
    uint8_t cert[PQAKE_MAX_CERT];
    size_t cert_len;
    uint8_t cert_fp[PQAKE_FP_LEN];
    uint8_t ta_vk[PQAKE_MAX_PK];
    /* certificates pre-loaded at registration (enables cached-certificate mode) */
    pqake_peer peers[PQAKE_MAX_PEERS];
    size_t npeers;
    /* replay cache of (ID, nonce, ts) */
    struct { uint8_t id[PQAKE_ID_LEN]; uint8_t n[PQAKE_NONCE_LEN]; uint64_t ts; } replay[PQAKE_REPLAY_SLOTS];
    size_t replay_next;
    /* policy */
    uint64_t skew_us;                   /* accepted |now - ts| (freshness window) */
    uint8_t require_flags;              /* GCS: flags every M1/R1 must carry (anti-downgrade) */
    uint8_t forbid_flags;               /* GCS: flags that are refused                       */
    int allow_ablation;                 /* accept PQAKE_FLAG_NOTH (evaluation only)           */
    int kem_only_cert;                  /* own certificate is version 2 (no entity sig key)  */
    uint64_t ticket_lifetime_us;        /* resumption ticket lifetime (default 1 h)          */
    /* GCS resumption ticket store: single-use, server-side state (strong anti-replay) */
    struct { uint8_t tid[PQAKE_TICKET_LEN]; uint8_t id[PQAKE_ID_LEN]; uint8_t rms[PQAKE_KEY_LEN];
             uint64_t expiry_us; uint8_t used; uint8_t valid; } tickets[PQAKE_MAX_TICKETS];
    size_t ticket_next;
    pqake_clock_fn clock;
    void *clock_ctx;
} pqake_party;

/* UAV-side resumption ticket (opaque id + resumption master secret) */
typedef struct {
    uint8_t valid;
    uint8_t suite_id;
    uint8_t gcs_id[PQAKE_ID_LEN];
    uint8_t tid[PQAKE_TICKET_LEN];
    uint8_t rms[PQAKE_KEY_LEN];
    uint64_t expiry_us;
} pqake_ticket;

int pqake_party_register(pqake_party *p, const pqake_ta *ta, uint8_t role, const uint8_t id[8],
                         uint64_t validity_us, uint64_t now_us);
/* kem_only = 1 issues a certificate without the entity signature key (cert version 2), used by
 * the KEM-authenticated mode; the TA still signs the certificate with Falcon. */
int pqake_party_register_ex(pqake_party *p, const pqake_ta *ta, uint8_t role, const uint8_t id[8],
                            uint64_t validity_us, uint64_t now_us, int kem_only);
int pqake_party_add_peer(pqake_party *p, const pqake_party *peer); /* pre-load peer cert */
void pqake_party_set_clock(pqake_party *p, pqake_clock_fn fn, void *ctx);
uint64_t pqake_party_now(const pqake_party *p);
void pqake_set_rng(pqake_rng_fn fn, void *ctx);   /* deterministic RNG for simulations */

/* --------------------------------------------------------------- session */
typedef enum { ST_IDLE = 0, ST_U_SENT_M1, ST_G_SENT_M2, ST_ESTABLISHED, ST_FAILED } pqake_state;

typedef struct {
    pqake_party *self;
    pqake_state state;
    uint8_t flags;
    uint8_t peer_id[PQAKE_ID_LEN];
    uint8_t peer_ek[PQAKE_MAX_PK];   /* peer long-term ML-KEM ek (from cert) */
    uint8_t peer_vk[PQAKE_MAX_PK];
    uint8_t n_u[PQAKE_NONCE_LEN], n_g[PQAKE_NONCE_LEN];
    uint8_t ss1[64], ss2[64], ss3[64]; /* ss3: KEMAUTH+EPH (encapsulated to the ephemeral ek) */
    uint8_t eph_dk[PQAKE_MAX_SK];    /* ephemeral variant only */
    int resumption;                  /* session established via R1/R2 */
    uint8_t k_gconf[PQAKE_KEY_LEN];  /* GCS -> UAV key confirmation (KEMAUTH, resumption) */
    uint8_t rms[PQAKE_KEY_LEN];      /* resumption master secret for the next ticket */
    uint8_t tid_new[PQAKE_TICKET_LEN];
    int has_ticket;
    pqake_ticket ticket_in;          /* UAV: ticket used for this resumption */
    uint8_t th[PQAKE_HASH_LEN];      /* H(H(M1) || M2) transcript hash */
    uint8_t m1_hash[PQAKE_HASH_LEN];
    /* derived keys */
    uint8_t k_conf[PQAKE_KEY_LEN];
    uint8_t k_u2g[PQAKE_KEY_LEN];
    uint8_t k_g2u[PQAKE_KEY_LEN];
    uint8_t sid[16];
    uint64_t tx_seq, rx_seq_max, rx_window;
    int secrets_erased;
    pqake_oplog log;                 /* ops executed by this party for this session */
} pqake_session;

void pqake_session_init(pqake_session *s, pqake_party *self, uint8_t flags);
void pqake_session_wipe(pqake_session *s);

/* UAV: step 2 — build M1 to GCS 'gcs_id' (the GCS ek/cert must be pre-loaded with add_peer) */
int pqake_uav_build_m1(pqake_session *s, const uint8_t gcs_id[8], uint8_t *out, size_t *outlen);
/* GCS: step 3 — verify M1 and build M2 */
int pqake_gcs_process_m1(pqake_session *s, const uint8_t *m1, size_t m1len, uint8_t *out,
                         size_t *outlen);
/* UAV: step 4 — verify M2, derive SK, build M3 */
int pqake_uav_process_m2(pqake_session *s, const uint8_t *m2, size_t m2len, uint8_t *out,
                         size_t *outlen);
/* GCS: step 5 — verify M3 (key confirmation) */
int pqake_gcs_process_m3(pqake_session *s, const uint8_t *m3, size_t m3len);

/* ---------------------------------------------------- PSK session resumption
 * R1 = 0x05|suite|flags|ID_U|tid|N_U|ts1|[epk]|tag1      tag1 = AEAD_{K1}(-; AD=R1 body)
 * R2 = 0x06|suite|flags|ID_G|N_G|ts2|[ct_e]|tid'|tag2     tag2 = AEAD_{K_gconf}(-; AD=TH)
 * M3 as in the full handshake (UAV key confirmation).  Tickets are single-use and rotate.
 * With PQAKE_FLAG_EPHEMERAL the session key also mixes an ephemeral ML-KEM secret (FS
 * against later compromise of the resumption secret). */
int pqake_session_export_ticket(const pqake_session *s, pqake_ticket *t); /* UAV, after M3 built */
int pqake_uav_build_r1(pqake_session *s, const pqake_ticket *t, uint8_t *out, size_t *outlen);
int pqake_gcs_process_r1(pqake_session *s, const uint8_t *r1, size_t r1len, uint8_t *out,
                         size_t *outlen);
int pqake_uav_process_r2(pqake_session *s, const uint8_t *r2, size_t r2len, uint8_t *out,
                         size_t *outlen); /* out = M3 */

/* Telemetry (step 5): Ascon-AEAD128 protected records.
 * Record = type(1) | seq(8) | AEAD(payload) | tag(16)  -> overhead 25 bytes */
#define PQAKE_DATA_OVERHEAD (1 + 8 + PQAKE_TAG_LEN)
int pqake_seal(pqake_session *s, const uint8_t *pt, size_t ptlen, uint8_t *out, size_t *outlen);
int pqake_open(pqake_session *s, const uint8_t *rec, size_t reclen, uint8_t *pt, size_t *ptlen);

/* Helper: peek message type and sender ID (for demultiplexing at the GCS) */
int pqake_peek(const uint8_t *msg, size_t len, uint8_t *type, uint8_t *suite_id);

/* timing helper */
uint64_t pqake_now_ns(void);
uint64_t pqake_rdtsc(void);

#ifdef __cplusplus
}
#endif
#endif
