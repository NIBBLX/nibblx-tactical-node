use crate::ffi::{secure_zero_bytes, sha3_256};
use std::env;
use std::path::Path;
use std::process::Command;

pub fn probe_tpm2_hardware() -> (&'static str, bool) {
    if Path::new("/dev/tpmrm0").exists() {
        ("HARDWARE_TPM2_RM_ACTIVE (/dev/tpmrm0)", true)
    } else if Path::new("/dev/tpm0").exists() {
        ("HARDWARE_TPM2_RAW_ACTIVE (/dev/tpm0)", true)
    } else {
        ("SOFTWARE_CSPRNG_FALLBACK (No /dev/tpmrm0 in host)", false)
    }
}

/*
 * Derives the 256-bit NIBBLX-512 SIV sealing key for persistent node identity keystores.
 * - If discrete TPM 2.0 (/dev/tpmrm0) and TACTICAL_TPM2_SEALED_HANDLE are present, invokes
 *   `tpm2_unseal -c <handle>` to unseal the PCR-bound hardware master secret.
 * - Otherwise derives the sealing key via 1,000-round domain-separated SHA3-256 KDF from
 *   the operator-supplied secret, explicitly zeroizing all intermediate key/passphrase buffers.
 */
pub fn derive_keystore_seal_key(passphrase: &str) -> ([u8; 32], &'static str) {
    let (_, has_tpm) = probe_tpm2_hardware();
    if has_tpm {
        if let Ok(handle) = env::var("TACTICAL_TPM2_SEALED_HANDLE") {
            if !handle.trim().is_empty() {
                if let Ok(mut out) = Command::new("tpm2_unseal").args(["-c", handle.trim()]).output() {
                    if out.status.success() && !out.stdout.is_empty() {
                        let mut buf = Vec::with_capacity(32 + out.stdout.len());
                        buf.extend_from_slice(b"NIBBLX-TPM2-UNSEAL-V1.3|");
                        buf.extend_from_slice(&out.stdout);
                        let key = sha3_256(&buf);
                        secure_zero_bytes(&mut buf);
                        secure_zero_bytes(&mut out.stdout);
                        return (key, "TPM2_PCR_UNSEALED");
                    }
                    secure_zero_bytes(&mut out.stdout);
                }
            }
        }
    }

    let mut seed = Vec::with_capacity(32 + passphrase.len());
    seed.extend_from_slice(b"NIBBLX-KEYSTORE-V1.3-KDF|");
    seed.extend_from_slice(passphrase.as_bytes());
    let mut state = sha3_256(&seed);
    secure_zero_bytes(&mut seed);

    let mut round_in = [0u8; 40];
    for r in 0u32..1000 {
        round_in[..32].copy_from_slice(&state);
        round_in[32..36].copy_from_slice(&r.to_be_bytes());
        round_in[36..40].copy_from_slice(b"NBKS");
        state = sha3_256(&round_in);
    }
    secure_zero_bytes(&mut round_in);
    (state, "SOFTWARE_SHA3_KDF")
}
