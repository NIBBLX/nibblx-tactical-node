/*
 * nibblx-tactical-node v1.3.1 — Post-Quantum Cryptography C ABI
 * Zero-Dependency Pure C++20:
 *   - FIPS-203 ML-KEM-1024 (k=4, n=256, q=3329, NIST Category 5, Constant-Time FO Implicit Rejection)
 *   - FIPS-203 ACVP Derandomized APIs: ML-KEM.KeyGen_internal(d,z) & ML-KEM.Encaps_internal(ek,m)
 *   - NIST SP 800-208 / RFC 8391 XMSS-SHA3-256 (PQ Hash-Based Signatures + Persistent Monotonic State)
 *   - Keccak-f[1600] (FIPS-202 SHA3-256, SHA3-512, SHAKE128, SHAKE256 + Official NIST KATs)
 *   - NIBBLX-512 2-Pass SIV AEAD (Nonce-Misuse Resistant, Constant-Time Tag Verify, Explicit Zeroization)
 *   - POSIX mlock() Secret RAM Pinning + Keyed-SHA3-256 Manifest MAC
 */
#ifndef TACTICAL_CRYPTO_H
#define TACTICAL_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TC_MLKEM1024_PK_BYTES  1568U
#define TC_MLKEM1024_SK_BYTES  3168U
#define TC_MLKEM1024_CT_BYTES  1568U
#define TC_MLKEM1024_SS_BYTES  32U

#define TC_SIV_KEY_BYTES       32U
#define TC_SIV_TAG_BYTES       32U

/*
 * XMSS-SHA3-256 (n=32, w=16, len=67, tree height H=6 -> 64 one-time PQ signatures per keypair)
 *   PK    = root(32) || pub_seed(32) = 64 bytes
 *   SIG   = leaf_idx(4) || r(32) || wots_sig(67*32=2144) || auth_path(6*32=192) = 2372 bytes
 *   STATE = sk_seed(32) || sk_prf(32) || pub_seed(32) || next_idx(4) = 100 bytes
 */
#define TC_XMSS_HEIGHT         6U
#define TC_XMSS_MAX_SIGS       (1U << TC_XMSS_HEIGHT)
#define TC_XMSS_PK_BYTES       64U
#define TC_XMSS_SIG_BYTES      (4U + 32U + 67U * 32U + TC_XMSS_HEIGHT * 32U)
#define TC_XMSS_STATE_BYTES    100U

typedef struct tc_xmss_keypair tc_xmss_keypair_t;

/* Explicit volatile memory zeroization (compiler cannot elide) */
void tc_secure_zero(void *ptr, size_t len);

/* Constant-time byte comparison (returns 0 if equal, non-zero otherwise) */
int tc_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

/* POSIX mlock() secret RAM pinning (returns 0 on lock success, -1 if OS RLIMIT_MEMLOCK denies) */
int tc_mlock_secret(void *ptr, size_t len);
void tc_munlock_secret(void *ptr, size_t len);

/* OS CSPRNG (Linux getrandom) */
int tc_random_bytes(uint8_t *out, size_t len);

/* SHA3-256 & SHA3-512 */
void tc_sha3_256(const uint8_t *in, size_t in_len, uint8_t out[32]);
void tc_sha3_512(const uint8_t *in, size_t in_len, uint8_t out[64]);

/* Keyed-SHA3-256 Manifest MAC */
void tc_manifest_mac(const uint8_t key[32],
                     const uint8_t *data, size_t data_len,
                     uint8_t out_mac[32]);
int  tc_manifest_verify(const uint8_t key[32],
                        const uint8_t *data, size_t data_len,
                        const uint8_t expected_mac[32]);

/* FIPS-203 ML-KEM-1024 (Randomized + ACVP Deterministic Internal Algorithms 16 & 17 + Sec 7.2 Key Check) */
int tc_mlkem1024_check_ek(const uint8_t pk[TC_MLKEM1024_PK_BYTES]);
int tc_mlkem1024_keygen_derand(const uint8_t d[32],
                               const uint8_t z[32],
                               uint8_t pk[TC_MLKEM1024_PK_BYTES],
                               uint8_t sk[TC_MLKEM1024_SK_BYTES]);

int tc_mlkem1024_keygen(uint8_t pk[TC_MLKEM1024_PK_BYTES],
                        uint8_t sk[TC_MLKEM1024_SK_BYTES]);

int tc_mlkem1024_encaps_derand(const uint8_t pk[TC_MLKEM1024_PK_BYTES],
                               const uint8_t m[32],
                               uint8_t ct[TC_MLKEM1024_CT_BYTES],
                               uint8_t ss[TC_MLKEM1024_SS_BYTES]);

int tc_mlkem1024_encaps(const uint8_t pk[TC_MLKEM1024_PK_BYTES],
                        uint8_t ct[TC_MLKEM1024_CT_BYTES],
                        uint8_t ss[TC_MLKEM1024_SS_BYTES]);

int tc_mlkem1024_decaps(const uint8_t sk[TC_MLKEM1024_SK_BYTES],
                        const uint8_t ct[TC_MLKEM1024_CT_BYTES],
                        uint8_t ss[TC_MLKEM1024_SS_BYTES]);

/* NIBBLX-512 2-Pass SIV AEAD */
int tc_siv_seal(const uint8_t key[TC_SIV_KEY_BYTES],
                const uint8_t *aad, size_t aad_len,
                const uint8_t *pt, size_t pt_len,
                uint8_t *ct, uint8_t tag[TC_SIV_TAG_BYTES]);

int tc_siv_open(const uint8_t key[TC_SIV_KEY_BYTES],
                const uint8_t *aad, size_t aad_len,
                const uint8_t *ct, size_t ct_len,
                const uint8_t tag[TC_SIV_TAG_BYTES],
                uint8_t *pt);

/* Post-Quantum Hash-Based Digital Signatures (XMSS-SHA3-256, RFC 8391 / NIST SP 800-208) */
tc_xmss_keypair_t *tc_xmss_keygen(uint8_t out_pk[TC_XMSS_PK_BYTES]);
void               tc_xmss_destroy(tc_xmss_keypair_t *kp);
uint32_t           tc_xmss_remaining_sigs(const tc_xmss_keypair_t *kp);
int                tc_xmss_sign(tc_xmss_keypair_t *kp,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out_sig[TC_XMSS_SIG_BYTES]);
int                tc_xmss_verify(const uint8_t pk[TC_XMSS_PK_BYTES],
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t sig[TC_XMSS_SIG_BYTES]);

/* XMSS Persistent State Serialization (for SIV-encrypted keystore across node reboots) */
int                tc_xmss_export_state(const tc_xmss_keypair_t *kp,
                                        uint8_t out_state[TC_XMSS_STATE_BYTES]);
tc_xmss_keypair_t *tc_xmss_import_state(const uint8_t in_state[TC_XMSS_STATE_BYTES],
                                        uint8_t out_pk[TC_XMSS_PK_BYTES]);

/* Official NIST FIPS-202 KAT verification (returns 0 on PASS) */
int tc_crypto_nist_kat(void);

/* Full self-test returning 0 on PASS */
int tc_crypto_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* TACTICAL_CRYPTO_H */
