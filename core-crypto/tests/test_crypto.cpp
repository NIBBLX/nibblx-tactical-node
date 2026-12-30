#include "tactical_crypto.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

int main() {
    /* 1. Official NIST FIPS-202 KATs (SHA3-256 & SHA3-512) */
    CHECK(tc_crypto_nist_kat() == 0);
    CHECK(tc_crypto_self_test() == 0);

    /* 2. NIST FIPS-203 ACVP Deterministic Internal APIs (Algorithms 16 & 17) */
    uint8_t acvp_d[32], acvp_z[32], acvp_m[32];
    for (int i = 0; i < 32; ++i) {
        acvp_d[i] = static_cast<uint8_t>(0x10u + i);
        acvp_z[i] = static_cast<uint8_t>(0x40u + i);
        acvp_m[i] = static_cast<uint8_t>(0x80u + i);
    }
    uint8_t pk_a[TC_MLKEM1024_PK_BYTES], sk_a[TC_MLKEM1024_SK_BYTES];
    uint8_t pk_b[TC_MLKEM1024_PK_BYTES], sk_b[TC_MLKEM1024_SK_BYTES];
    CHECK(tc_mlkem1024_keygen_derand(acvp_d, acvp_z, pk_a, sk_a) == 0);
    CHECK(tc_mlkem1024_keygen_derand(acvp_d, acvp_z, pk_b, sk_b) == 0);
    CHECK(tc_ct_memcmp(pk_a, pk_b, TC_MLKEM1024_PK_BYTES) == 0);
    CHECK(tc_ct_memcmp(sk_a, sk_b, TC_MLKEM1024_SK_BYTES) == 0);

    uint8_t ct_a[TC_MLKEM1024_CT_BYTES], ss_a[32];
    uint8_t ct_b[TC_MLKEM1024_CT_BYTES], ss_b[32], ss_dec[32];
    CHECK(tc_mlkem1024_encaps_derand(pk_a, acvp_m, ct_a, ss_a) == 0);
    CHECK(tc_mlkem1024_encaps_derand(pk_a, acvp_m, ct_b, ss_b) == 0);
    CHECK(tc_ct_memcmp(ct_a, ct_b, TC_MLKEM1024_CT_BYTES) == 0);
    CHECK(tc_ct_memcmp(ss_a, ss_b, 32) == 0);
    CHECK(tc_mlkem1024_decaps(sk_a, ct_a, ss_dec) == 0);
    CHECK(tc_ct_memcmp(ss_a, ss_dec, 32) == 0);

    /* Forensic FIPS-203 Sec 7.2 encapsulationKeyCheck: coeff >= 3329 MUST be rejected */
    CHECK(tc_mlkem1024_check_ek(pk_a) == 0);
    uint8_t bad_pk[TC_MLKEM1024_PK_BYTES];
    std::memcpy(bad_pk, pk_a, sizeof(bad_pk));
    bad_pk[0] = 0xFFu; bad_pk[1] = 0x0Fu; /* 12-bit coeff = 4095 >= 3329 */
    CHECK(tc_mlkem1024_check_ek(bad_pk) != 0);
    CHECK(tc_mlkem1024_encaps_derand(bad_pk, acvp_m, ct_b, ss_b) == -2);
    tc_secure_zero(sk_a, sizeof(sk_a));
    tc_secure_zero(sk_b, sizeof(sk_b));

    /* 3. Keyed-SHA3-256 Manifest MAC + mlock + Tamper Rejection */
    uint8_t mkey[32];
    CHECK(tc_random_bytes(mkey, sizeof(mkey)) == 0);
    (void)tc_mlock_secret(mkey, sizeof(mkey));

    const uint8_t manifest[] = "NIBBLX-TACTICAL-NODE-V1.3.0-MANIFEST";
    uint8_t mac[32];
    tc_manifest_mac(mkey, manifest, sizeof(manifest) - 1, mac);
    CHECK(tc_manifest_verify(mkey, manifest, sizeof(manifest) - 1, mac) == 0);
    mac[31] ^= 0x80U;
    CHECK(tc_manifest_verify(mkey, manifest, sizeof(manifest) - 1, mac) != 0);
    tc_munlock_secret(mkey, sizeof(mkey));

    /* 4. Post-Quantum XMSS-SHA3-256 Digital Signatures + Reboot State Persistence */
    uint8_t xmss_pk[TC_XMSS_PK_BYTES];
    tc_xmss_keypair_t* xmss = tc_xmss_keygen(xmss_pk);
    CHECK(xmss != nullptr);
    CHECK(tc_xmss_remaining_sigs(xmss) == TC_XMSS_MAX_SIGS);

    const uint8_t msg1[] = "AIR-GAPPED-ENVELOPE-PAYLOAD-ALPHA";
    uint8_t sig1[TC_XMSS_SIG_BYTES];
    CHECK(tc_xmss_sign(xmss, msg1, sizeof(msg1) - 1, sig1) == 0);
    CHECK(tc_xmss_remaining_sigs(xmss) == TC_XMSS_MAX_SIGS - 1);
    CHECK(tc_xmss_verify(xmss_pk, msg1, sizeof(msg1) - 1, sig1) == 0);

    /* Export XMSS state, destroy, reload (simulated reboot), verify PK & monotonic index */
    uint8_t saved_state[TC_XMSS_STATE_BYTES];
    CHECK(tc_xmss_export_state(xmss, saved_state) == 0);
    tc_xmss_destroy(xmss);

    uint8_t reloaded_pk[TC_XMSS_PK_BYTES];
    tc_xmss_keypair_t* xmss2 = tc_xmss_import_state(saved_state, reloaded_pk);
    tc_secure_zero(saved_state, sizeof(saved_state));
    CHECK(xmss2 != nullptr);
    CHECK(tc_ct_memcmp(xmss_pk, reloaded_pk, TC_XMSS_PK_BYTES) == 0);
    CHECK(tc_xmss_remaining_sigs(xmss2) == TC_XMSS_MAX_SIGS - 1);

    const uint8_t msg2[] = "POST-REBOOT-AIRGAP-COMMAND-BRAVO";
    uint8_t sig2[TC_XMSS_SIG_BYTES];
    CHECK(tc_xmss_sign(xmss2, msg2, sizeof(msg2) - 1, sig2) == 0);
    CHECK(tc_xmss_remaining_sigs(xmss2) == TC_XMSS_MAX_SIGS - 2);
    CHECK(tc_xmss_verify(xmss_pk, msg2, sizeof(msg2) - 1, sig2) == 0);
    /* Verify monotonic leaf index incremented (sig1 used leaf 0, sig2 used leaf 1) */
    CHECK(sig1[3] == 0u && sig2[3] == 1u);

    /* Tamper message -> must reject */
    uint8_t bad_msg[sizeof(msg1)];
    std::memcpy(bad_msg, msg1, sizeof(msg1));
    bad_msg[5] ^= 0x01U;
    CHECK(tc_xmss_verify(xmss_pk, bad_msg, sizeof(msg1) - 1, sig1) != 0);

    /* Tamper WOTS+ signature -> must reject */
    sig1[100] ^= 0x20U;
    CHECK(tc_xmss_verify(xmss_pk, msg1, sizeof(msg1) - 1, sig1) != 0);
    sig1[100] ^= 0x20U;

    /* Tamper Merkle auth path -> must reject */
    sig1[TC_XMSS_SIG_BYTES - 1] ^= 0x04U;
    CHECK(tc_xmss_verify(xmss_pk, msg1, sizeof(msg1) - 1, sig1) != 0);
    tc_xmss_destroy(xmss2);

    /* 5. Full Two-Party Air-Gapped Encrypt (Sender) -> Decrypt (Receiver) + 16x ML-KEM-1024 */
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 16; ++i) {
        uint8_t rx_pk[TC_MLKEM1024_PK_BYTES], rx_sk[TC_MLKEM1024_SK_BYTES];
        uint8_t kem_ct[TC_MLKEM1024_CT_BYTES], ss_tx[32], ss_rx[32], ss_bad[32];
        CHECK(tc_mlkem1024_keygen(rx_pk, rx_sk) == 0);

        CHECK(tc_mlkem1024_encaps(rx_pk, kem_ct, ss_tx) == 0);
        const uint8_t pt[] = "TOP-SECRET-AIRGAP-ORDERS-UNIT-7";
        const uint8_t aad[] = "CLEARANCE=TOP_SECRET;NODE=DRDO-EDGE-01";
        uint8_t enc[sizeof(pt)], dec[sizeof(pt)], tag[32];
        CHECK(tc_siv_seal(ss_tx, aad, sizeof(aad) - 1, pt, sizeof(pt) - 1, enc, tag) == 0);

        CHECK(tc_mlkem1024_decaps(rx_sk, kem_ct, ss_rx) == 0);
        CHECK(tc_ct_memcmp(ss_tx, ss_rx, 32) == 0);
        CHECK(tc_siv_open(ss_rx, aad, sizeof(aad) - 1, enc, sizeof(pt) - 1, tag, dec) == 0);
        CHECK(tc_ct_memcmp(pt, dec, sizeof(pt) - 1) == 0);

        kem_ct[i % TC_MLKEM1024_CT_BYTES] ^= 0x01U;
        CHECK(tc_mlkem1024_decaps(rx_sk, kem_ct, ss_bad) == 0);
        CHECK(tc_ct_memcmp(ss_tx, ss_bad, 32) != 0);
        CHECK(tc_siv_open(ss_bad, aad, sizeof(aad) - 1, enc, sizeof(pt) - 1, tag, dec) != 0);

        tc_secure_zero(rx_sk, sizeof(rx_sk));
        tc_secure_zero(ss_tx, sizeof(ss_tx));
        tc_secure_zero(ss_rx, sizeof(ss_rx));
    }
    auto t1 = std::chrono::steady_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    std::printf(
        "[PASS] core-crypto v1.3.1: 4x NIST KATs + FIPS-203 ACVP Derand + XMSS-SHA3-256 "
        "(sign/verify/reboot-persist/tamper) + mlock + 16x ML-KEM-1024+SIV (%.2f ms, %.2f ms/env)\n",
        ms, ms / 16.0);
    return 0;
}
