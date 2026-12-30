<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="tacticald/assets/nibblx-logo-white.png">
    <source media="(prefers-color-scheme: light)" srcset="tacticald/assets/nibblx-logo-dark.png">
    <img alt="NIBBLX" src="tacticald/assets/nibblx-logo-dark.png" height="44">
  </picture>

  <h1>nibblx-tactical-node</h1>
  <p>Zero-dependency post-quantum edge node in C++20 and <code>std</code>-only Rust.</p>

  <p>
    <img src="https://img.shields.io/badge/version-v1.3.1-0f172a?style=flat-square" alt="Version v1.3.1">
    <img src="https://img.shields.io/badge/dependencies-0_external-16a34a?style=flat-square" alt="Zero External Dependencies">
    <img src="https://img.shields.io/badge/SBOM-CycloneDX_1.5-475569?style=flat-square" alt="CycloneDX 1.5">
    <img src="https://img.shields.io/badge/license-Source--Available_(Evaluation)-2563eb?style=flat-square" alt="Source-Available License">
  </p>
</div>

## Overview

`nibblx-tactical-node` combines four standalone C++20 libraries into a single `std`-only Rust HTTP/1.1 control plane (`tacticald`) with a QEMU memory-fabric bridge (`faultplane-qemu`). The codebase has zero external Rust crates and zero third-party C/C++ dependencies, builds cleanly under `-Wall -Wextra -Werror -Wpedantic -Wshadow` and `RUSTFLAGS="-D warnings"`, and runs fully offline.

## Components

| Module | Language | Scope & Verified v1.3.1 Behavior |
|---|---|---|
| `core-crypto` | C++20 | FIPS-203 ML-KEM-1024 (`k=4, n=256, q=3329`, ACVP deterministic Algorithms 16/17, Section 7.2 `ek` modulus validation, streaming SHAKE128 XOF), NIST SP 800-208 / RFC 8391 XMSS-SHA3-256 (`H=6, w=16`, persistent monotonic state), Keccak-f[1600] (4x FIPS-202 KATs), NIBBLX-512 2-pass SIV AEAD, POSIX `mlock()`, explicit volatile zeroization. |
| `core-pir-search` | C++20 | 2-shard XOR-PIR with constant-time scan, SQ8 vector reranking, clearance enforcement (`1..3`), fail-closed `EINTR`-safe CSPRNG, and stack zeroization (`126 us/query`). |
| `core-ternary-ai` | C++20 | 3-layer BitNet b1.58 QAT classifier (`32 -> 128 -> 64 -> 5`, 12,608 weights in `{-1, 0, +1}`, 2-bit packed = `3,152 B` / `16.0x` vs FP32, `31.1%` sparsity, no float multiplies in GEMV, SHA-256 weight manifest check, 64-byte `NBTF` binary sensor frame parser, `72,627 inf/s`). |
| `core-vm-fabric` | C++20 | 3-tier memory fabric (`engine-io`: Hot-LRU -> L1 compressed ZPool -> L2 SIV-encrypted storage, per-tenant deduplication isolation; 7/7 Release, ASan/UBSan, TSan) and QEMU bridge (`qemu-bridge` / `faultplane-qemu`). |
| `tacticald` | Rust (`std` only) | FFI control plane, `mlock`-pinned node identity persisted in an atomic `0600` SIV-encrypted keystore (`TACTICAL_KEYSTORE_PATH`) with optional TPM 2.0 (`/dev/tpmrm0`) unseal hook, canonical length-prefixed SHA3-256 audit log (capped at 65,536 entries), Bearer auth, 64-connection cap, Prometheus `/metrics`, and embedded offline web UI. |

## Build & Verification

Requires `g++` (C++20), `make`, `cargo`/`rustc`, and `python3` (for SBOM generation or QAT retraining).

```bash
# Build all four C++20 modules and tacticald (release)
make all

# Run unit tests across all C++20 modules, Rust tests, and daemon self-test
make test

# Run ASan/UBSan builds across all C++20 modules
make test-asan

# Run 2-node reboot-persistence E2E suite and installer dry-run
make test-e2e
sh deploy/install.sh --dry-run

# Regenerate CycloneDX 1.5 SBOM
python3 tools/generate_sbom.py
```

## Running `tacticald`

```bash
TACTICAL_AUTH_TOKEN="replace-with-strong-token" \
TACTICAL_KEYSTORE_PATH="./node.keystore" \
./tacticald/target/release/tacticald serve 127.0.0.1:9208
```

Open `http://127.0.0.1:9208` in a local browser for the embedded UI (no external network or CDN requests).

## HTTP API

All `/api/*` endpoints and `/metrics` require `Authorization: Bearer <TACTICAL_AUTH_TOKEN>` when `TACTICAL_AUTH_TOKEN` is set.

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Embedded offline web UI |
| `/healthz` | `GET` | Liveness check (`200 OK`) |
| `/metrics` | `GET` | Prometheus text exposition metrics |
| `/api/v1/status` | `GET` | Engine status, version (`1.3.1`), and audit log state |
| `/api/v1/security/posture` | `GET` | NIST KAT status, `mlock`, TPM 2.0 probe, AI weight SHA-256, and evaluation metrics |
| `/api/v1/crypto/public-key` | `GET` | Node ML-KEM-1024 and XMSS-SHA3-256 public keys |
| `/api/v1/crypto/encrypt` | `POST` | Encrypt payload to a peer ML-KEM-1024 public key and sign with XMSS-SHA3-256 |
| `/api/v1/crypto/decrypt` | `POST` | Verify peer XMSS-SHA3-256 signature and decrypt ML-KEM-1024 + SIV envelope |
| `/api/v1/pir/search` | `POST` | 2-shard XOR-PIR lookup (`{"cluster": 8, "clearance": 3}`) |
| `/api/v1/ai/classify` | `POST` | Ternary classification on a telemetry profile |
| `/api/v1/ai/classify-frame` | `POST` | Ternary classification on a 64-byte `NBTF` binary sensor frame |
| `/api/v1/vm/tier-burst` | `POST` | Multi-clearance (`1..3`) memory fabric tiering and isolation test |
| `/api/v1/audit/verify` | `GET` | Verify SHA3-256 hash chain integrity across retained audit entries |
| `/api/v1/audit/export` | `GET` | Export HMAC-SHA3-256 signed audit bundle |

## Repository Files & License

- **SBOM**: [`docs/sbom-cyclonedx.json`](docs/sbom-cyclonedx.json)
- **Technical Note**: [`docs/DRDO_TDF_CONCEPT_NOTE.md`](docs/DRDO_TDF_CONCEPT_NOTE.md)
- **Security Policy**: [`SECURITY.md`](SECURITY.md)
- **License**: Source-available for non-commercial evaluation and technical audit only — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Commercial use, hosted services, and redistribution require a separate written license.
