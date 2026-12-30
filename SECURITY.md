# Security Policy — nibblx-tactical-node

## Supported Versions

| Version | Security Support |
| :--- | :--- |
| `v1.3.x` | Active (Forensic-Hardened Release) |
| `< v1.3.0` | Unsupported — upgrade to `v1.3.1` or newer |

## Cryptographic & Air-Gap Security Invariants

- **Zero External Dependencies**: No third-party C/C++ libraries or external Rust crates.
- **Post-Quantum Primitives**: FIPS-203 ML-KEM-1024 (with Section 7.2 `ek` modulus validation and ACVP deterministic internal APIs), NIST SP 800-208 XMSS-SHA3-256, and NIBBLX-512 2-Pass SIV AEAD.
- **Secret Hygiene**: `mlock()` secret RAM pinning, explicit volatile zeroization (`tc_secure_zero`), and `0600` atomic SIV-encrypted persistent keystore (`TACTICAL_KEYSTORE_PATH`) with optional TPM 2.0 `/dev/tpmrm0` unseal hook.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security, cryptographic, or side-channel vulnerabilities.

1. Use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") on the repository, or contact the NIBBLX security team directly via official channels.
2. Include the affected component (`core-crypto`, `core-pir-search`, `core-ternary-ai`, `core-vm-fabric`, or `tacticald`), exact reproduction steps, and expected vs. observed behavior.
3. For classified or air-gapped defence evaluations (DRDO / STQC / iDEX), follow the designated out-of-band secure disclosure channel established in the evaluation agreement.
