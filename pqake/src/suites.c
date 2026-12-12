/* suites.c — crypto suite bindings.
 *   Post-quantum: liboqs (ML-KEM FIPS 203, Falcon, ML-DSA FIPS 204)
 *   Ascon: official ascon-c v1.3.0 (NIST SP 800-232 Ascon-AEAD128 / Ascon-XOF128)
 *   Classical + AES baselines: OpenSSL 3 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include "pqake.h"

#include <oqs/oqs.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

/* ascon-c eBACS interface (asconaeadxof128/opt64) */
int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen, const unsigned char *m,
                        unsigned long long mlen, const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *nsec, const unsigned char *npub, const unsigned char *k);
int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen, unsigned char *nsec,
                        const unsigned char *c, unsigned long long clen, const unsigned char *ad,
                        unsigned long long adlen, const unsigned char *npub, const unsigned char *k);
int crypto_hash(unsigned char *out, const unsigned char *in, unsigned long long inlen);

/* ============================================================ liboqs KEM */
static int oqs_kem_keypair(const pqake_kem *k, uint8_t *pk, uint8_t *sk) {
    return OQS_KEM_keypair((OQS_KEM *)k->impl, pk, sk) == OQS_SUCCESS ? 0 : -1;
}
static int oqs_kem_encaps(const pqake_kem *k, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return OQS_KEM_encaps((OQS_KEM *)k->impl, ct, ss, pk) == OQS_SUCCESS ? 0 : -1;
}
static int oqs_kem_decaps(const pqake_kem *k, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return OQS_KEM_decaps((OQS_KEM *)k->impl, ss, ct, sk) == OQS_SUCCESS ? 0 : -1;
}

/* ============================================================ liboqs SIG */
static int oqs_sig_keypair(const pqake_sig *s, uint8_t *pk, uint8_t *sk) {
    return OQS_SIG_keypair((OQS_SIG *)s->impl, pk, sk) == OQS_SUCCESS ? 0 : -1;
}
static int oqs_sig_sign(const pqake_sig *s, uint8_t *sig, size_t *siglen, const uint8_t *m,
                        size_t mlen, const uint8_t *sk) {
    return OQS_SIG_sign((OQS_SIG *)s->impl, sig, siglen, m, mlen, sk) == OQS_SUCCESS ? 0 : -1;
}
static int oqs_sig_verify(const pqake_sig *s, const uint8_t *m, size_t mlen, const uint8_t *sig,
                          size_t siglen, const uint8_t *pk) {
    return OQS_SIG_verify((OQS_SIG *)s->impl, m, mlen, sig, siglen, pk) == OQS_SUCCESS ? 0 : -1;
}

/* ========================================================= Ascon symmetric */
static void ascon_kdf64(uint8_t out[64], const uint8_t *in, size_t inlen) {
    crypto_hash(out, in, inlen); /* Ascon-XOF128, 512-bit output */
}
static void ascon_hash32(uint8_t out[32], const uint8_t *in, size_t inlen) {
    uint8_t t[64];
    crypto_hash(t, in, inlen);
    memcpy(out, t, 32);
}
static int ascon_enc(uint8_t *c, size_t *clen, const uint8_t *m, size_t mlen, const uint8_t *ad,
                     size_t adlen, const uint8_t nonce[16], const uint8_t key[16]) {
    unsigned long long cl = 0;
    int r = crypto_aead_encrypt(c, &cl, m, mlen, ad, adlen, NULL, nonce, key);
    *clen = (size_t)cl;
    return r;
}
static int ascon_dec(uint8_t *m, size_t *mlen, const uint8_t *c, size_t clen, const uint8_t *ad,
                     size_t adlen, const uint8_t nonce[16], const uint8_t key[16]) {
    unsigned long long ml = 0;
    int r = crypto_aead_decrypt(m, &ml, NULL, c, clen, ad, adlen, nonce, key);
    *mlen = (size_t)ml;
    return r == 0 ? 0 : -1;
}
static const pqake_sym SYM_ASCON = {"Ascon-XOF128/Ascon-AEAD128", ascon_kdf64, ascon_hash32,
                                    ascon_enc, ascon_dec};

/* ================================================ AES-GCM / HKDF-SHA256 */
static void sha256(uint8_t out[32], const uint8_t *in, size_t inlen) {
    unsigned int l = 32;
    EVP_Digest(in, inlen, out, &l, EVP_sha256(), NULL);
}
static void hkdf_kdf64(uint8_t out[64], const uint8_t *in, size_t inlen) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    OSSL_PARAM params[4];
    static const char info[] = "PQAKE-SK";
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)in, inlen);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, sizeof info - 1);
    params[3] = OSSL_PARAM_construct_end();
    EVP_KDF_derive(kctx, out, 64, params);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
}
static int gcm_enc(uint8_t *c, size_t *clen, const uint8_t *m, size_t mlen, const uint8_t *ad,
                   size_t adlen, const uint8_t nonce[16], const uint8_t key[16]) {
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int l = 0, ok = 1;
    ok &= EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), NULL, key, nonce); /* default IV len 12 */
    if (adlen) ok &= EVP_EncryptUpdate(x, NULL, &l, ad, (int)adlen);
    ok &= EVP_EncryptUpdate(x, c, &l, m, (int)mlen);
    ok &= EVP_EncryptFinal_ex(x, c + l, &l);
    ok &= EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_GET_TAG, 16, c + mlen);
    EVP_CIPHER_CTX_free(x);
    *clen = mlen + 16;
    return ok ? 0 : -1;
}
static int gcm_dec(uint8_t *m, size_t *mlen, const uint8_t *c, size_t clen, const uint8_t *ad,
                   size_t adlen, const uint8_t nonce[16], const uint8_t key[16]) {
    if (clen < 16) return -1;
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int l = 0, ok = 1;
    size_t pl = clen - 16;
    ok &= EVP_DecryptInit_ex(x, EVP_aes_128_gcm(), NULL, key, nonce);
    if (adlen) ok &= EVP_DecryptUpdate(x, NULL, &l, ad, (int)adlen);
    ok &= EVP_DecryptUpdate(x, m, &l, c, (int)pl);
    ok &= EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_SET_TAG, 16, (void *)(c + pl));
    ok &= EVP_DecryptFinal_ex(x, m + l, &l) > 0;
    EVP_CIPHER_CTX_free(x);
    *mlen = pl;
    return ok ? 0 : -1;
}
static const pqake_sym SYM_AES = {"HKDF-SHA256/AES-128-GCM", hkdf_kdf64, sha256, gcm_enc, gcm_dec};

/* ============================================== classical: X25519 DHKEM */
static int x25519_keypair(const pqake_kem *k, uint8_t *pk, uint8_t *sk) {
    (void)k;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_keygen_init(c);
    EVP_PKEY_keygen(c, &key);
    size_t l = 32;
    EVP_PKEY_get_raw_public_key(key, pk, &l);
    l = 32;
    EVP_PKEY_get_raw_private_key(key, sk, &l);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(c);
    return 0;
}
static int x25519_dh(uint8_t out[32], const uint8_t sk[32], const uint8_t pk[32]) {
    EVP_PKEY *a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sk, 32);
    EVP_PKEY *b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pk, 32);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(a, NULL);
    size_t l = 32;
    int ok = EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, b) > 0 &&
             EVP_PKEY_derive(c, out, &l) > 0;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    return ok ? 0 : -1;
}
/* DHKEM-style: ss = SHA256(dh || epk || pk_R) */
static void dhkem_ss(uint8_t *ss, const uint8_t *dh, size_t dhl, const uint8_t *epk, size_t el,
                     const uint8_t *pkr, size_t pl) {
    uint8_t buf[256];
    memcpy(buf, dh, dhl);
    memcpy(buf + dhl, epk, el);
    memcpy(buf + dhl + el, pkr, pl);
    sha256(ss, buf, dhl + el + pl);
}
static int x25519_encaps(const pqake_kem *k, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    uint8_t esk[32], dh[32];
    x25519_keypair(k, ct, esk);
    if (x25519_dh(dh, esk, pk)) return -1;
    dhkem_ss(ss, dh, 32, ct, 32, pk, 32);
    OPENSSL_cleanse(esk, 32);
    return 0;
}
/* sk layout for X25519 DHKEM: sk(32) || pk(32) so decaps can bind pk_R */
static int x25519_keypair_full(const pqake_kem *k, uint8_t *pk, uint8_t *sk) {
    x25519_keypair(k, pk, sk);
    memcpy(sk + 32, pk, 32);
    return 0;
}
static int x25519_decaps(const pqake_kem *k, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    (void)k;
    uint8_t dh[32];
    if (x25519_dh(dh, sk, ct)) return -1;
    dhkem_ss(ss, dh, 32, ct, 32, sk + 32, 32);
    return 0;
}

/* ============================================== classical: P-256 DHKEM */
static int p256_keypair(const pqake_kem *k, uint8_t *pk, uint8_t *sk) {
    (void)k;
    EC_KEY *e = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(e);
    EC_POINT_point2oct(EC_KEY_get0_group(e), EC_KEY_get0_public_key(e),
                       POINT_CONVERSION_UNCOMPRESSED, pk, 65, NULL);
    BN_bn2binpad(EC_KEY_get0_private_key(e), sk, 32);
    memcpy(sk + 32, pk, 65);
    EC_KEY_free(e);
    return 0;
}
static int p256_dh(uint8_t out[32], const uint8_t sk[32], const uint8_t pk[65]) {
    EC_KEY *e = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *g = EC_KEY_get0_group(e);
    BIGNUM *d = BN_bin2bn(sk, 32, NULL);
    EC_POINT *P = EC_POINT_new(g);
    int ok = EC_POINT_oct2point(g, P, pk, 65, NULL) == 1;
    EC_KEY_set_private_key(e, d);
    ok = ok && ECDH_compute_key(out, 32, P, e, NULL) == 32;
    EC_POINT_free(P);
    BN_free(d);
    EC_KEY_free(e);
    return ok ? 0 : -1;
}
static int p256_encaps(const pqake_kem *k, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    uint8_t esk[32 + 65], dh[32];
    p256_keypair(k, ct, esk);
    if (p256_dh(dh, esk, pk)) return -1;
    dhkem_ss(ss, dh, 32, ct, 65, pk, 65);
    OPENSSL_cleanse(esk, sizeof esk);
    return 0;
}
static int p256_decaps(const pqake_kem *k, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    (void)k;
    uint8_t dh[32];
    if (p256_dh(dh, sk, ct)) return -1;
    dhkem_ss(ss, dh, 32, ct, 65, sk + 32, 65);
    return 0;
}

/* ============================================== classical: Ed25519 */
static int ed_keypair(const pqake_sig *s, uint8_t *pk, uint8_t *sk) {
    (void)s;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY_keygen_init(c);
    EVP_PKEY_keygen(c, &key);
    size_t l = 32;
    EVP_PKEY_get_raw_public_key(key, pk, &l);
    l = 32;
    EVP_PKEY_get_raw_private_key(key, sk, &l);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(c);
    return 0;
}
static int ed_sign(const pqake_sig *s, uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                   const uint8_t *sk) {
    (void)s;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    *siglen = 64;
    int ok = EVP_DigestSignInit(c, NULL, NULL, NULL, key) > 0 &&
             EVP_DigestSign(c, sig, siglen, m, mlen) > 0;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}
static int ed_verify(const pqake_sig *s, const uint8_t *m, size_t mlen, const uint8_t *sig,
                     size_t siglen, const uint8_t *pk) {
    (void)s;
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk, 32);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = EVP_DigestVerifyInit(c, NULL, NULL, NULL, key) > 0 &&
             EVP_DigestVerify(c, sig, siglen, m, mlen) == 1;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}

/* ============================================== classical: ECDSA P-256 */
static int ecdsa_keypair(const pqake_sig *s, uint8_t *pk, uint8_t *sk) {
    (void)s;
    uint8_t tmp[97];
    p256_keypair(NULL, pk, tmp);
    memcpy(sk, tmp, 32);
    return 0;
}
static int ecdsa_sign(const pqake_sig *s, uint8_t *sig, size_t *siglen, const uint8_t *m,
                      size_t mlen, const uint8_t *sk) {
    (void)s;
    uint8_t h[32];
    sha256(h, m, mlen);
    EC_KEY *e = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *d = BN_bin2bn(sk, 32, NULL);
    EC_KEY_set_private_key(e, d);
    unsigned int l = 0;
    int ok = ECDSA_sign(0, h, 32, sig, &l, e) == 1;
    *siglen = l;
    BN_free(d);
    EC_KEY_free(e);
    return ok ? 0 : -1;
}
static int ecdsa_verify(const pqake_sig *s, const uint8_t *m, size_t mlen, const uint8_t *sig,
                        size_t siglen, const uint8_t *pk) {
    (void)s;
    uint8_t h[32];
    sha256(h, m, mlen);
    EC_KEY *e = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *P = EC_POINT_new(EC_KEY_get0_group(e));
    int ok = EC_POINT_oct2point(EC_KEY_get0_group(e), P, pk, 65, NULL) == 1 &&
             EC_KEY_set_public_key(e, P) == 1 && ECDSA_verify(0, h, 32, sig, (int)siglen, e) == 1;
    EC_POINT_free(P);
    EC_KEY_free(e);
    return ok ? 0 : -1;
}

/* ============================================================ registry */
static pqake_kem KEM_MLKEM512, KEM_MLKEM768, KEM_MLKEM1024;
static pqake_sig SIG_FALCON512, SIG_FALCON1024, SIG_FALCONP512, SIG_FALCONP1024, SIG_MLDSA44,
    SIG_MLDSA65, SIG_MLDSA87;
static const pqake_kem KEM_X25519 = {"X25519-DHKEM", 32, 64, 32, 32, x25519_keypair_full,
                                     x25519_encaps, x25519_decaps, NULL};
static const pqake_kem KEM_P256 = {"P256-DHKEM", 65, 97, 65, 32, p256_keypair, p256_encaps,
                                   p256_decaps, NULL};
static const pqake_sig SIG_ED25519 = {"Ed25519", 32, 32, 64, ed_keypair, ed_sign, ed_verify, NULL};
static const pqake_sig SIG_ECDSA = {"ECDSA-P256", 65, 32, 72, ecdsa_keypair, ecdsa_sign,
                                    ecdsa_verify, NULL};

/* v1 suites keep their ids/names (results of the first study stay reproducible). The full
 * combinatorial set is generated at init with names  K<kem>-<sig>-<sym>, ids 16.. :
 *   kem in {512,768,1024}; sig in {F512,F1024,F512P,F1024P,D44,D65,D87}; sym in {ASCON,AES} */
#define MAX_SUITES 64
static pqake_suite SUITES[MAX_SUITES] = {
    {1, "P-512", &KEM_MLKEM512, &SIG_FALCON512, &SYM_ASCON},
    {2, "P-768", &KEM_MLKEM768, &SIG_FALCON512, &SYM_ASCON},
    {3, "P-1024", &KEM_MLKEM1024, &SIG_FALCON1024, &SYM_ASCON},
    {4, "P-512-AES", &KEM_MLKEM512, &SIG_FALCON512, &SYM_AES},
    {5, "D-44", &KEM_MLKEM512, &SIG_MLDSA44, &SYM_ASCON},
    {6, "D-44-AES", &KEM_MLKEM512, &SIG_MLDSA44, &SYM_AES},
    {7, "C-X25519", &KEM_X25519, &SIG_ED25519, &SYM_AES},
    {8, "C-P256", &KEM_P256, &SIG_ECDSA, &SYM_AES},
};
static size_t NSUITES = 8;
static char g_names[MAX_SUITES][24];

static int bind_kem(pqake_kem *k, const char *alg) {
    OQS_KEM *o = OQS_KEM_new(alg);
    if (!o) return -1;
    k->name = o->method_name;
    k->pk_len = o->length_public_key;
    k->sk_len = o->length_secret_key;
    k->ct_len = o->length_ciphertext;
    k->ss_len = o->length_shared_secret;
    k->keypair = oqs_kem_keypair;
    k->encaps = oqs_kem_encaps;
    k->decaps = oqs_kem_decaps;
    k->impl = o;
    return 0;
}
static int bind_sig(pqake_sig *s, const char *alg) {
    OQS_SIG *o = OQS_SIG_new(alg);
    if (!o) return -1;
    s->name = o->method_name;
    s->pk_len = o->length_public_key;
    s->sk_len = o->length_secret_key;
    s->sig_max = o->length_signature;
    s->keypair = oqs_sig_keypair;
    s->sign = oqs_sig_sign;
    s->verify = oqs_sig_verify;
    s->impl = o;
    return 0;
}

static int g_inited = 0;
int pqake_init(void) {
    if (g_inited) return 0;
    OQS_init();
    if (bind_kem(&KEM_MLKEM512, OQS_KEM_alg_ml_kem_512) || bind_kem(&KEM_MLKEM768, OQS_KEM_alg_ml_kem_768) ||
        bind_kem(&KEM_MLKEM1024, OQS_KEM_alg_ml_kem_1024) ||
        bind_sig(&SIG_FALCON512, OQS_SIG_alg_falcon_512) ||
        bind_sig(&SIG_FALCON1024, OQS_SIG_alg_falcon_1024) ||
        bind_sig(&SIG_MLDSA44, OQS_SIG_alg_ml_dsa_44))
        return -1;
    /* optional algorithms: suites are generated only if liboqs provides them */
    int have_fp512 = !bind_sig(&SIG_FALCONP512, OQS_SIG_alg_falcon_padded_512);
    int have_fp1024 = !bind_sig(&SIG_FALCONP1024, OQS_SIG_alg_falcon_padded_1024);
    int have_d65 = !bind_sig(&SIG_MLDSA65, OQS_SIG_alg_ml_dsa_65);
    int have_d87 = !bind_sig(&SIG_MLDSA87, OQS_SIG_alg_ml_dsa_87);
    struct { const char *n; pqake_kem *k; } kems[] = {
        {"K512", &KEM_MLKEM512}, {"K768", &KEM_MLKEM768}, {"K1024", &KEM_MLKEM1024}};
    struct { const char *n; pqake_sig *s; int ok; } sigs[] = {
        {"F512", &SIG_FALCON512, 1},     {"F1024", &SIG_FALCON1024, 1},
        {"F512P", &SIG_FALCONP512, have_fp512}, {"F1024P", &SIG_FALCONP1024, have_fp1024},
        {"D44", &SIG_MLDSA44, 1},        {"D65", &SIG_MLDSA65, have_d65},
        {"D87", &SIG_MLDSA87, have_d87}};
    struct { const char *n; const pqake_sym *y; } syms[] = {{"ASCON", &SYM_ASCON}, {"AES", &SYM_AES}};
    uint8_t id = 16;
    for (size_t a = 0; a < 3; a++)
        for (size_t b = 0; b < sizeof sigs / sizeof sigs[0]; b++)
            for (size_t c = 0; c < 2; c++) {
                if (!sigs[b].ok || NSUITES >= MAX_SUITES) { id++; continue; }
                snprintf(g_names[NSUITES], sizeof g_names[0], "%s-%s-%s", kems[a].n, sigs[b].n, syms[c].n);
                SUITES[NSUITES] = (pqake_suite){id++, g_names[NSUITES], kems[a].k, sigs[b].s, syms[c].y};
                NSUITES++;
            }
    g_inited = 1;
    return 0;
}
void pqake_cleanup(void) {
    if (!g_inited) return;
    pqake_kem *ks[] = {&KEM_MLKEM512, &KEM_MLKEM768, &KEM_MLKEM1024};
    pqake_sig *ss[] = {&SIG_FALCON512, &SIG_FALCON1024, &SIG_FALCONP512, &SIG_FALCONP1024,
                       &SIG_MLDSA44, &SIG_MLDSA65, &SIG_MLDSA87};
    for (size_t i = 0; i < 3; i++) if (ks[i]->impl) OQS_KEM_free(ks[i]->impl);
    for (size_t i = 0; i < 7; i++) if (ss[i]->impl) OQS_SIG_free(ss[i]->impl);
    OQS_destroy();
    g_inited = 0;
}

const pqake_suite *pqake_suite_by_name(const char *name) {
    for (size_t i = 0; i < NSUITES; i++)
        if (!strcmp(SUITES[i].name, name)) return &SUITES[i];
    return NULL;
}
const pqake_suite *pqake_suite_by_id(uint8_t id) {
    for (size_t i = 0; i < NSUITES; i++)
        if (SUITES[i].id == id) return &SUITES[i];
    return NULL;
}
size_t pqake_suite_count(void) { return NSUITES; }
const pqake_suite *pqake_suite_at(size_t i) { return i < NSUITES ? &SUITES[i] : NULL; }
