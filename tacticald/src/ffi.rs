#![allow(dead_code)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use std::time::Instant;

/* ===================== 1. core-crypto FFI ===================== */
pub const TC_MLKEM1024_PK_BYTES: usize = 1568;
pub const TC_MLKEM1024_SK_BYTES: usize = 3168;
pub const TC_MLKEM1024_CT_BYTES: usize = 1568;
pub const TC_MLKEM1024_SS_BYTES: usize = 32;
pub const TC_SIV_KEY_BYTES: usize = 32;
pub const TC_SIV_TAG_BYTES: usize = 32;
pub const TC_XMSS_PK_BYTES: usize = 64;
pub const TC_XMSS_SIG_BYTES: usize = 4 + 32 + 67 * 32 + 6 * 32;
pub const TC_XMSS_STATE_BYTES: usize = 100;
const KEYSTORE_MAGIC: &[u8; 8] = b"NBKS0130";
const KEYSTORE_AAD: &[u8] = b"NIBBLX-KEYSTORE-V1.3|ML-KEM-1024+XMSS-SHA3-256";
const KEYSTORE_PT_BYTES: usize = TC_MLKEM1024_PK_BYTES + TC_MLKEM1024_SK_BYTES + TC_XMSS_STATE_BYTES;

#[repr(C)]
pub struct TcXmssKeypair {
    _private: [u8; 0],
}

/* ===================== 2. core-pir-search FFI ===================== */
pub const TPIR_DIM: usize = 64;
pub const TPIR_MAX_PAYLOAD: usize = 128;

#[repr(C)]
pub struct TpirIndex {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone)]
pub struct TpirResult {
    pub doc_id: u32,
    pub clearance_level: u32,
    pub score: i32,
    pub title: [c_char; TPIR_MAX_PAYLOAD],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TpirStats {
    pub total_docs: u64,
    pub total_clusters: u64,
    pub pir_queries_served: u64,
    pub bytes_transferred_total: u64,
    pub last_query_us: u64,
}

/* ===================== 3. core-ternary-ai FFI ===================== */
pub const TACTICAL_AI_IN_DIM: usize = 32;
pub const TACTICAL_AI_OUT_DIM: usize = 5;
pub const TACTICAL_RAW_FRAME_MAGIC: u32 = 0x4E42_5446;

#[repr(C)]
pub struct TacticalAiCtx {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TacticalRawFrame {
    pub magic: u32,
    pub sensor_type: u16,
    pub flags: u16,
    pub ambient_health: f32,
    pub rf_burst_score: f32,
    pub ew_jamming_score: f32,
    pub perimeter_score: f32,
    pub cyber_exfil_score: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TacticalAiResult {
    pub class_id: i32,
    pub confidence: f32,
    pub scores: [f32; TACTICAL_AI_OUT_DIM],
    pub latency_us: f64,
    pub zero_mul_ops: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TacticalAiStats {
    pub packed_weight_bytes: usize,
    pub fp32_equiv_bytes: usize,
    pub compression_ratio: f32,
    pub input_dim: u32,
    pub hidden_dim: u32,
    pub output_dim: u32,
    pub total_inferences: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TacticalAiEval {
    pub total_samples: u32,
    pub correct_samples: u32,
    pub false_positives: u32,
    pub accuracy_pct: f32,
    pub false_positive_rate_pct: f32,
}

/* ===================== 4. core-vm-fabric FFI ===================== */
pub const FP_ENGINE_PAGE_SIZE: usize = 4096;

#[repr(C)]
pub struct FpEngine {
    _private: [u8; 0],
}

#[repr(C)]
pub struct FpEngineConfig {
    pub ring_capacity_pages: u32,
    pub backpressure_pct: u32,
    pub hot_lru_capacity: u32,
    pub zpool_capacity_pages: u32,
    pub enable_io_uring: u32,
    pub enable_encryption: u32,
    pub enable_cross_vm_dedup: u32,
    pub enable_persistent_reload: u32,
    pub tier_backing_path: *const c_char,
    pub siv_master_key: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FpEngineStats {
    pub pages_ingested: u64,
    pub pages_drained: u64,
    pub pages_zero_skipped: u64,
    pub pages_evicted_cold: u64,
    pub pages_faulted_in: u64,
    pub pages_lru_auto_evicted: u64,
    pub compaction_runs: u64,
    pub compaction_bytes_reclaimed: u64,
    pub ring_drops: u64,
    pub raw_bytes_in: u64,
    pub compressed_bytes_out: u64,
    pub drain_time_ns_total: u64,
    pub dedup_hits: u64,
    pub dedup_bytes_saved: u64,
    pub ghost_reentries: u64,
    pub scan_bypasses: u64,
    pub prefetch_predictions: u64,
    pub encrypted_pages_written: u64,
    pub crypto_auth_verified: u64,
    pub crypto_auth_failures: u64,
    pub zpool_hits: u64,
    pub zpool_pages_resident: u64,
    pub zpool_bytes_used: u64,
    pub l2_nvme_spills: u64,
    pub tenant_isolation_blocks: u64,
    pub reap_prefetched_pages: u64,
    pub manifest_saves: u64,
    pub manifest_reloaded_pages: u64,
    pub ring_occupancy_pct: u32,
    pub backpressure_active: u32,
    pub io_uring_active: u32,
    pub uffd_syscall_available: u32,
    pub encryption_active: u32,
    pub dedup_active: u32,
    pub key_source: u32,
}

extern "C" {
    /* core-crypto */
    fn tc_secure_zero(ptr: *mut c_void, len: usize);
    fn tc_ct_memcmp(a: *const u8, b: *const u8, len: usize) -> c_int;
    fn tc_mlock_secret(ptr: *mut c_void, len: usize) -> c_int;
    fn tc_munlock_secret(ptr: *mut c_void, len: usize);
    fn tc_random_bytes(out: *mut u8, len: usize) -> c_int;
    fn tc_sha3_256(inp: *const u8, in_len: usize, out: *mut u8);
    fn tc_manifest_mac(key: *const u8, data: *const u8, data_len: usize, out_mac: *mut u8);
    fn tc_manifest_verify(key: *const u8, data: *const u8, data_len: usize, expected_mac: *const u8) -> c_int;
    fn tc_mlkem1024_keygen_derand(d: *const u8, z: *const u8, pk: *mut u8, sk: *mut u8) -> c_int;
    fn tc_mlkem1024_keygen(pk: *mut u8, sk: *mut u8) -> c_int;
    fn tc_mlkem1024_encaps_derand(pk: *const u8, m: *const u8, ct: *mut u8, ss: *mut u8) -> c_int;
    fn tc_mlkem1024_encaps(pk: *const u8, ct: *mut u8, ss: *mut u8) -> c_int;
    fn tc_mlkem1024_decaps(sk: *const u8, ct: *const u8, ss: *mut u8) -> c_int;
    fn tc_siv_seal(
        key: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
        ct: *mut u8,
        tag: *mut u8,
    ) -> c_int;
    fn tc_siv_open(
        key: *const u8,
        aad: *const u8,
        aad_len: usize,
        ct: *const u8,
        ct_len: usize,
        tag: *const u8,
        pt: *mut u8,
    ) -> c_int;
    fn tc_xmss_keygen(out_pk: *mut u8) -> *mut TcXmssKeypair;
    fn tc_xmss_destroy(kp: *mut TcXmssKeypair);
    fn tc_xmss_remaining_sigs(kp: *const TcXmssKeypair) -> u32;
    fn tc_xmss_sign(kp: *mut TcXmssKeypair, msg: *const u8, msg_len: usize, out_sig: *mut u8) -> c_int;
    fn tc_xmss_verify(pk: *const u8, msg: *const u8, msg_len: usize, sig: *const u8) -> c_int;
    fn tc_xmss_export_state(kp: *const TcXmssKeypair, out_state: *mut u8) -> c_int;
    fn tc_xmss_import_state(in_state: *const u8, out_pk: *mut u8) -> *mut TcXmssKeypair;
    fn tc_crypto_nist_kat() -> c_int;
    fn tc_crypto_self_test() -> c_int;

    /* core-pir-search */
    fn tpir_create(num_clusters: u32) -> *mut TpirIndex;
    fn tpir_destroy(idx: *mut TpirIndex);
    fn tpir_insert_doc(
        idx: *mut TpirIndex,
        doc_id: u32,
        cluster_id: u32,
        clearance_level: u32,
        vec: *const i8,
        title: *const c_char,
    ) -> c_int;
    fn tpir_oblivious_search(
        idx: *mut TpirIndex,
        target_cluster: u32,
        query_vec: *const i8,
        caller_clearance: u32,
        out_best: *mut TpirResult,
    ) -> c_int;
    fn tpir_get_stats(idx: *const TpirIndex, out_stats: *mut TpirStats);
    fn tpir_self_test() -> c_int;

    /* core-ternary-ai */
    fn tactical_ai_create() -> *mut TacticalAiCtx;
    fn tactical_ai_destroy(ctx: *mut TacticalAiCtx);
    fn tactical_ai_classify(ctx: *mut TacticalAiCtx, features: *const f32, out_result: *mut TacticalAiResult) -> c_int;
    fn tactical_ai_classify_raw_frame(ctx: *mut TacticalAiCtx, frame: *const TacticalRawFrame, out_result: *mut TacticalAiResult) -> c_int;
    fn tactical_ai_verify_model_integrity(ctx: *const TacticalAiCtx, out_hash_hex: *mut c_char) -> c_int;
    fn tactical_ai_eval_confusion_matrix(ctx: *mut TacticalAiCtx, out_eval: *mut TacticalAiEval) -> c_int;
    fn tactical_ai_verify_bit_exact(ctx: *const TacticalAiCtx, out_max_err: *mut f64) -> c_int;
    fn tactical_ai_get_stats(ctx: *const TacticalAiCtx, out_stats: *mut TacticalAiStats) -> c_int;
    fn tactical_ai_class_name(class_id: i32) -> *const c_char;

    /* core-vm-fabric */
    fn fp_engine_create(cfg: *const FpEngineConfig) -> *mut FpEngine;
    fn fp_engine_destroy(eng: *mut FpEngine);
    fn fp_engine_set_vm_tenant(eng: *mut FpEngine, vm_id: u32, tenant_id: u32) -> c_int;
    fn fp_engine_evict_cold(eng: *mut FpEngine, vm_id: u32, vaddr: u64, page_4k: *const u8) -> c_int;
    fn fp_engine_fault_in(eng: *mut FpEngine, vm_id: u32, vaddr: u64, out_page_4k: *mut u8) -> c_int;
    fn fp_engine_get_stats(eng: *const FpEngine, out_stats: *mut FpEngineStats);
    fn fp_engine_self_test(tmp_backing_path: *const c_char) -> c_int;
}

/* ===================== Safe Rust Utilities ===================== */

pub fn secure_zero_bytes(buf: &mut [u8]) {
    if !buf.is_empty() {
        unsafe { tc_secure_zero(buf.as_mut_ptr() as *mut c_void, buf.len()); }
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { tc_sha3_256(data.as_ptr(), data.len(), out.as_mut_ptr()); }
    out
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    unsafe { tc_ct_memcmp(a.as_ptr(), b.as_ptr(), a.len()) == 0 }
}

pub fn probe_mlock_support() -> bool {
    let mut buf = [0u8; 64];
    unsafe {
        let ok = tc_mlock_secret(buf.as_mut_ptr() as *mut c_void, buf.len()) == 0;
        tc_munlock_secret(buf.as_mut_ptr() as *mut c_void, buf.len());
        ok
    }
}

pub fn sign_manifest_hmac_sha3(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = [0u8; 32];
    unsafe { tc_manifest_mac(key.as_ptr(), data.as_ptr(), data.len(), mac.as_mut_ptr()); }
    mac
}

pub fn verify_manifest_hmac_sha3(key: &[u8; 32], data: &[u8], mac: &[u8; 32]) -> bool {
    unsafe { tc_manifest_verify(key.as_ptr(), data.as_ptr(), data.len(), mac.as_ptr()) == 0 }
}

pub fn random_key_32() -> [u8; 32] {
    let mut k = [0u8; 32];
    unsafe { let _ = tc_random_bytes(k.as_mut_ptr(), k.len()); }
    k
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err("hex string has odd length".to_string());
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for chunk in b.chunks_exact(2) {
        let hi = match chunk[0] {
            b'0'..=b'9' => chunk[0] - b'0',
            b'a'..=b'f' => chunk[0] - b'a' + 10,
            b'A'..=b'F' => chunk[0] - b'A' + 10,
            _ => return Err("invalid hex character".to_string()),
        };
        let lo = match chunk[1] {
            b'0'..=b'9' => chunk[1] - b'0',
            b'a'..=b'f' => chunk[1] - b'a' + 10,
            b'A'..=b'F' => chunk[1] - b'A' + 10,
            _ => return Err("invalid hex character".to_string()),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/* ===================== Persistent Node Identity (KEM + PQ Sig) ===================== */

pub struct NodeIdentity {
    pub kem_pk: Vec<u8>,
    kem_sk: Vec<u8>,
    pub xmss_pk: [u8; TC_XMSS_PK_BYTES],
    xmss_kp: *mut TcXmssKeypair,
    keystore_path: Option<String>,
    seal_key: [u8; 32],
    pub persisted: bool,
    pub key_seal_mode: &'static str,
}

unsafe impl Send for NodeIdentity {}

impl NodeIdentity {
    pub fn generate() -> Result<Self, String> {
        let mut kem_pk = vec![0u8; TC_MLKEM1024_PK_BYTES];
        let mut kem_sk = vec![0u8; TC_MLKEM1024_SK_BYTES];
        unsafe {
            let _ = tc_mlock_secret(kem_sk.as_mut_ptr() as *mut c_void, kem_sk.len());
            if tc_mlkem1024_keygen(kem_pk.as_mut_ptr(), kem_sk.as_mut_ptr()) != 0 {
                tc_munlock_secret(kem_sk.as_mut_ptr() as *mut c_void, kem_sk.len());
                return Err("ML-KEM-1024 identity keygen failed".to_string());
            }
        }
        let mut xmss_pk = [0u8; TC_XMSS_PK_BYTES];
        let xmss_kp = unsafe { tc_xmss_keygen(xmss_pk.as_mut_ptr()) };
        if xmss_kp.is_null() {
            unsafe { tc_munlock_secret(kem_sk.as_mut_ptr() as *mut c_void, kem_sk.len()); }
            return Err("XMSS-SHA3-256 identity keygen failed".to_string());
        }
        Ok(Self {
            kem_pk,
            kem_sk,
            xmss_pk,
            xmss_kp,
            keystore_path: None,
            seal_key: [0u8; 32],
            persisted: false,
            key_seal_mode: "EPHEMERAL_RAM_ONLY",
        })
    }

    pub fn load_or_create(
        keystore_path: Option<String>,
        seal_key: [u8; 32],
        key_seal_mode: &'static str,
    ) -> Result<Self, String> {
        let path_str = match keystore_path {
            Some(p) if !p.trim().is_empty() => p,
            _ => return Self::generate(),
        };

        if std::path::Path::new(&path_str).exists() {
            let raw = std::fs::read(&path_str)
                .map_err(|e| format!("failed to read keystore {}: {}", path_str, e))?;
            let expected_len = 8 + TC_SIV_TAG_BYTES + KEYSTORE_PT_BYTES;
            if raw.len() != expected_len || &raw[0..8] != KEYSTORE_MAGIC {
                return Err("corrupted or incompatible keystore header".to_string());
            }
            let tag = &raw[8..8 + TC_SIV_TAG_BYTES];
            let ct = &raw[8 + TC_SIV_TAG_BYTES..];
            let mut pt = vec![0u8; KEYSTORE_PT_BYTES];
            let rc = unsafe {
                tc_siv_open(
                    seal_key.as_ptr(),
                    KEYSTORE_AAD.as_ptr(),
                    KEYSTORE_AAD.len(),
                    ct.as_ptr(),
                    ct.len(),
                    tag.as_ptr(),
                    pt.as_mut_ptr(),
                )
            };
            if rc != 0 {
                unsafe { tc_secure_zero(pt.as_mut_ptr() as *mut c_void, pt.len()); }
                return Err("keystore SIV authentication failed (wrong secret or tampered file)".to_string());
            }

            let kem_pk = pt[0..TC_MLKEM1024_PK_BYTES].to_vec();
            let mut kem_sk = vec![0u8; TC_MLKEM1024_SK_BYTES];
            unsafe { let _ = tc_mlock_secret(kem_sk.as_mut_ptr() as *mut c_void, kem_sk.len()); }
            kem_sk.copy_from_slice(&pt[TC_MLKEM1024_PK_BYTES..TC_MLKEM1024_PK_BYTES + TC_MLKEM1024_SK_BYTES]);

            let xmss_state = &pt[TC_MLKEM1024_PK_BYTES + TC_MLKEM1024_SK_BYTES..KEYSTORE_PT_BYTES];
            let mut xmss_pk = [0u8; TC_XMSS_PK_BYTES];
            let xmss_kp = unsafe { tc_xmss_import_state(xmss_state.as_ptr(), xmss_pk.as_mut_ptr()) };
            unsafe { tc_secure_zero(pt.as_mut_ptr() as *mut c_void, pt.len()); }
            if xmss_kp.is_null() {
                unsafe { tc_munlock_secret(kem_sk.as_mut_ptr() as *mut c_void, kem_sk.len()); }
                return Err("failed to reconstruct XMSS keypair from keystore".to_string());
            }

            return Ok(Self {
                kem_pk,
                kem_sk,
                xmss_pk,
                xmss_kp,
                keystore_path: Some(path_str),
                seal_key,
                persisted: true,
                key_seal_mode,
            });
        }

        let mut id = Self::generate()?;
        id.keystore_path = Some(path_str);
        id.seal_key = seal_key;
        id.key_seal_mode = key_seal_mode;
        id.save_to_disk()?;
        id.persisted = true;
        Ok(id)
    }

    pub fn save_to_disk(&self) -> Result<(), String> {
        let path_str = match &self.keystore_path {
            Some(p) => p,
            None => return Ok(()),
        };
        let mut xmss_state = [0u8; TC_XMSS_STATE_BYTES];
        let rc_exp = unsafe { tc_xmss_export_state(self.xmss_kp, xmss_state.as_mut_ptr()) };
        if rc_exp != 0 {
            return Err("tc_xmss_export_state failed".to_string());
        }

        let mut pt = Vec::with_capacity(KEYSTORE_PT_BYTES);
        pt.extend_from_slice(&self.kem_pk);
        pt.extend_from_slice(&self.kem_sk);
        pt.extend_from_slice(&xmss_state);
        unsafe { tc_secure_zero(xmss_state.as_mut_ptr() as *mut c_void, xmss_state.len()); }

        let mut ct = vec![0u8; pt.len()];
        let mut tag = [0u8; TC_SIV_TAG_BYTES];
        let rc_seal = unsafe {
            tc_siv_seal(
                self.seal_key.as_ptr(),
                KEYSTORE_AAD.as_ptr(),
                KEYSTORE_AAD.len(),
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        unsafe { tc_secure_zero(pt.as_mut_ptr() as *mut c_void, pt.len()); }
        if rc_seal != 0 {
            return Err("keystore SIV seal failed".to_string());
        }

        let mut blob = Vec::with_capacity(8 + TC_SIV_TAG_BYTES + ct.len());
        blob.extend_from_slice(KEYSTORE_MAGIC);
        blob.extend_from_slice(&tag);
        blob.extend_from_slice(&ct);

        if let Some(parent) = std::path::Path::new(path_str).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let tmp_path = format!("{}.tmp", path_str);
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("failed to open tmp keystore {}: {}", tmp_path, e))?;
            f.write_all(&blob).map_err(|e| format!("failed to write keystore: {}", e))?;
            f.sync_all().map_err(|e| format!("failed to fsync keystore: {}", e))?;
        }
        std::fs::rename(&tmp_path, path_str)
            .map_err(|e| format!("failed to atomically rename keystore: {}", e))?;
        Ok(())
    }

    pub fn remaining_sigs(&self) -> u32 {
        unsafe { tc_xmss_remaining_sigs(self.xmss_kp) }
    }

    pub fn sign_pq(&mut self, msg: &[u8]) -> Result<([u8; TC_XMSS_SIG_BYTES], [u8; TC_XMSS_PK_BYTES]), String> {
        if self.remaining_sigs() == 0 {
            /* Automatic forward-secure key rotation when 64 one-time leaves are exhausted */
            let mut new_pk = [0u8; TC_XMSS_PK_BYTES];
            let new_kp = unsafe { tc_xmss_keygen(new_pk.as_mut_ptr()) };
            if new_kp.is_null() {
                return Err("XMSS key rotation failed".to_string());
            }
            unsafe { tc_xmss_destroy(self.xmss_kp); }
            self.xmss_kp = new_kp;
            self.xmss_pk = new_pk;
        }
        let mut sig = [0u8; TC_XMSS_SIG_BYTES];
        let rc = unsafe { tc_xmss_sign(self.xmss_kp, msg.as_ptr(), msg.len(), sig.as_mut_ptr()) };
        if rc != 0 {
            return Err("XMSS-SHA3-256 sign failed".to_string());
        }
        /* Persist monotonic XMSS leaf index immediately to prevent one-time leaf reuse on reboot */
        if self.keystore_path.is_some() {
            self.save_to_disk()?;
        }
        Ok((sig, self.xmss_pk))
    }

    pub fn verify_pq(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if pk.len() != TC_XMSS_PK_BYTES || sig.len() != TC_XMSS_SIG_BYTES {
            return false;
        }
        unsafe { tc_xmss_verify(pk.as_ptr(), msg.as_ptr(), msg.len(), sig.as_ptr()) == 0 }
    }
}

impl Drop for NodeIdentity {
    fn drop(&mut self) {
        unsafe {
            tc_munlock_secret(self.kem_sk.as_mut_ptr() as *mut c_void, self.kem_sk.len());
            tc_secure_zero(self.seal_key.as_mut_ptr() as *mut c_void, self.seal_key.len());
            if !self.xmss_kp.is_null() {
                tc_xmss_destroy(self.xmss_kp);
                self.xmss_kp = ptr::null_mut();
            }
        }
    }
}

pub fn verify_fips203_acvp_derand() -> bool {
    let d = [0x2Au8; 32];
    let z = [0x55u8; 32];
    let m = [0xA5u8; 32];
    let mut pk1 = vec![0u8; TC_MLKEM1024_PK_BYTES];
    let mut sk1 = vec![0u8; TC_MLKEM1024_SK_BYTES];
    let mut pk2 = vec![0u8; TC_MLKEM1024_PK_BYTES];
    let mut sk2 = vec![0u8; TC_MLKEM1024_SK_BYTES];
    let mut ct1 = vec![0u8; TC_MLKEM1024_CT_BYTES];
    let mut ss1 = [0u8; TC_MLKEM1024_SS_BYTES];
    let mut ct2 = vec![0u8; TC_MLKEM1024_CT_BYTES];
    let mut ss2 = [0u8; TC_MLKEM1024_SS_BYTES];
    let mut ss_dec = [0u8; TC_MLKEM1024_SS_BYTES];

    let ok = unsafe {
        tc_mlkem1024_keygen_derand(d.as_ptr(), z.as_ptr(), pk1.as_mut_ptr(), sk1.as_mut_ptr()) == 0
            && tc_mlkem1024_keygen_derand(d.as_ptr(), z.as_ptr(), pk2.as_mut_ptr(), sk2.as_mut_ptr()) == 0
            && tc_ct_memcmp(pk1.as_ptr(), pk2.as_ptr(), TC_MLKEM1024_PK_BYTES) == 0
            && tc_ct_memcmp(sk1.as_ptr(), sk2.as_ptr(), TC_MLKEM1024_SK_BYTES) == 0
            && tc_mlkem1024_encaps_derand(pk1.as_ptr(), m.as_ptr(), ct1.as_mut_ptr(), ss1.as_mut_ptr()) == 0
            && tc_mlkem1024_encaps_derand(pk1.as_ptr(), m.as_ptr(), ct2.as_mut_ptr(), ss2.as_mut_ptr()) == 0
            && tc_ct_memcmp(ct1.as_ptr(), ct2.as_ptr(), TC_MLKEM1024_CT_BYTES) == 0
            && tc_ct_memcmp(ss1.as_ptr(), ss2.as_ptr(), 32) == 0
            && tc_mlkem1024_decaps(sk1.as_ptr(), ct1.as_ptr(), ss_dec.as_mut_ptr()) == 0
            && tc_ct_memcmp(ss1.as_ptr(), ss_dec.as_ptr(), 32) == 0
    };
    unsafe {
        tc_secure_zero(sk1.as_mut_ptr() as *mut c_void, sk1.len());
        tc_secure_zero(sk2.as_mut_ptr() as *mut c_void, sk2.len());
    }
    ok
}

/* ===================== Air-Gapped Sealed Envelope (Sender -> Receiver) ===================== */

pub struct SealedEnvelope {
    pub kem_ct_hex: String,
    pub siv_tag_hex: String,
    pub ciphertext_hex: String,
    pub aad: String,
    pub pq_sig_hex: String,
    pub signer_pk_hex: String,
    pub latency_us: f64,
}

pub struct DecryptedEnvelope {
    pub plaintext: String,
    pub aad: String,
    pub pq_sig_verified: bool,
    pub latency_us: f64,
}

fn build_envelope_transcript(aad: &[u8], kem_ct: &[u8], tag: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(32 + aad.len() + kem_ct.len() + tag.len() + ct.len());
    t.extend_from_slice(b"NIBBLX-AIRGAP-ENVELOPE-V1.2|");
    t.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    t.extend_from_slice(aad);
    t.extend_from_slice(kem_ct);
    t.extend_from_slice(tag);
    t.extend_from_slice(ct);
    t
}

pub fn encrypt_airgap_envelope(
    recipient_kem_pk: &[u8],
    signer: &mut NodeIdentity,
    plaintext: &[u8],
    aad: &str,
) -> Result<SealedEnvelope, String> {
    if recipient_kem_pk.len() != TC_MLKEM1024_PK_BYTES {
        return Err(format!("invalid recipient ML-KEM-1024 pk length: {}", recipient_kem_pk.len()));
    }
    let t0 = Instant::now();
    let mut kem_ct = vec![0u8; TC_MLKEM1024_CT_BYTES];
    let mut ss = [0u8; TC_MLKEM1024_SS_BYTES];
    let mut ct = vec![0u8; plaintext.len()];
    let mut tag = [0u8; TC_SIV_TAG_BYTES];

    let rc_enc = unsafe {
        tc_mlkem1024_encaps(recipient_kem_pk.as_ptr(), kem_ct.as_mut_ptr(), ss.as_mut_ptr())
    };
    if rc_enc != 0 {
        return Err("ML-KEM-1024 encaps failed".to_string());
    }

    let rc_siv = unsafe {
        tc_siv_seal(
            ss.as_ptr(),
            aad.as_bytes().as_ptr(),
            aad.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            ct.as_mut_ptr(),
            tag.as_mut_ptr(),
        )
    };
    unsafe { tc_secure_zero(ss.as_mut_ptr() as *mut c_void, ss.len()); }
    if rc_siv != 0 {
        return Err("NIBBLX-512 SIV seal failed".to_string());
    }

    let transcript = build_envelope_transcript(aad.as_bytes(), &kem_ct, &tag, &ct);
    let (pq_sig, signer_pk) = signer.sign_pq(&transcript)?;

    Ok(SealedEnvelope {
        kem_ct_hex: hex_encode(&kem_ct),
        siv_tag_hex: hex_encode(&tag),
        ciphertext_hex: hex_encode(&ct),
        aad: aad.to_string(),
        pq_sig_hex: hex_encode(&pq_sig),
        signer_pk_hex: hex_encode(&signer_pk),
        latency_us: t0.elapsed().as_secs_f64() * 1_000_000.0,
    })
}

pub fn decrypt_airgap_envelope(
    receiver: &NodeIdentity,
    kem_ct_hex: &str,
    siv_tag_hex: &str,
    ciphertext_hex: &str,
    aad: &str,
    pq_sig_hex: &str,
    signer_pk_hex: &str,
) -> Result<DecryptedEnvelope, String> {
    let t0 = Instant::now();
    let kem_ct = hex_decode(kem_ct_hex)?;
    let tag = hex_decode(siv_tag_hex)?;
    let ct = hex_decode(ciphertext_hex)?;
    let pq_sig = hex_decode(pq_sig_hex)?;
    let signer_pk = hex_decode(signer_pk_hex)?;

    if kem_ct.len() != TC_MLKEM1024_CT_BYTES {
        return Err("invalid kem_ct length (expected 1568 bytes)".to_string());
    }
    if tag.len() != TC_SIV_TAG_BYTES {
        return Err("invalid siv_tag length (expected 32 bytes)".to_string());
    }
    if pq_sig.len() != TC_XMSS_SIG_BYTES || signer_pk.len() != TC_XMSS_PK_BYTES {
        return Err("invalid XMSS-SHA3-256 signature or public key length".to_string());
    }

    /* Step 1: Verify Post-Quantum Sender Signature BEFORE decapsulating */
    let transcript = build_envelope_transcript(aad.as_bytes(), &kem_ct, &tag, &ct);
    if !NodeIdentity::verify_pq(&signer_pk, &transcript, &pq_sig) {
        return Err("PQ_SIGNATURE_INVALID: XMSS-SHA3-256 envelope authenticity failed".to_string());
    }

    /* Step 2: ML-KEM-1024 Decapsulate using Receiver's persistent mlock-pinned secret key */
    let mut ss = [0u8; TC_MLKEM1024_SS_BYTES];
    let rc_dec = unsafe {
        tc_mlkem1024_decaps(receiver.kem_sk.as_ptr(), kem_ct.as_ptr(), ss.as_mut_ptr())
    };
    if rc_dec != 0 {
        unsafe { tc_secure_zero(ss.as_mut_ptr() as *mut c_void, ss.len()); }
        return Err("ML-KEM-1024 decaps failed".to_string());
    }

    /* Step 3: NIBBLX-512 2-Pass SIV AEAD Open (rejects tampered ct, tag, aad, or FO-rejected ss) */
    let mut pt = vec![0u8; ct.len()];
    let rc_open = unsafe {
        tc_siv_open(
            ss.as_ptr(),
            aad.as_bytes().as_ptr(),
            aad.len(),
            ct.as_ptr(),
            ct.len(),
            tag.as_ptr(),
            pt.as_mut_ptr(),
        )
    };
    unsafe { tc_secure_zero(ss.as_mut_ptr() as *mut c_void, ss.len()); }

    if rc_open != 0 {
        unsafe { tc_secure_zero(pt.as_mut_ptr() as *mut c_void, pt.len()); }
        return Err("SIV_AUTH_FAILED: tampered envelope or wrong recipient key".to_string());
    }

    let plaintext = String::from_utf8(pt).map_err(|_| "decrypted payload is not valid UTF-8".to_string())?;
    Ok(DecryptedEnvelope {
        plaintext,
        aad: aad.to_string(),
        pq_sig_verified: true,
        latency_us: t0.elapsed().as_secs_f64() * 1_000_000.0,
    })
}

pub fn run_nist_kat() -> bool {
    unsafe { tc_crypto_nist_kat() == 0 }
}

pub fn run_crypto_self_test() -> bool {
    unsafe { tc_crypto_self_test() == 0 }
}

pub fn run_pir_self_test() -> bool {
    unsafe { tpir_self_test() == 0 }
}

pub fn run_vm_fabric_self_test(tmp_path: &str) -> bool {
    let cpath = CString::new(tmp_path).expect("valid path");
    unsafe { fp_engine_self_test(cpath.as_ptr()) == 0 }
}

/* ===================== PIR Vault Wrapper ===================== */

pub struct PirVault {
    ptr: *mut TpirIndex,
}

unsafe impl Send for PirVault {}

impl PirVault {
    pub fn new_seeded() -> Result<Self, String> {
        let ptr = unsafe { tpir_create(16) };
        if ptr.is_null() {
            return Err("tpir_create failed".to_string());
        }
        let dossiers: &[(u32, u32, u32, &str)] = &[
            (101, 0, 1, "FIELD-OPS: Sector-Alpha Patrol Comms Frequency Plan"),
            (102, 1, 1, "FIELD-OPS: Forward Base Weather & Solar Microgrid Log"),
            (103, 2, 1, "FIELD-OPS: Unmanned Ground Sensor Calibration Table"),
            (104, 3, 1, "FIELD-OPS: Border Perimeter Thermal Camera Baseline"),
            (201, 4, 2, "SECRET: Counter-UAS RF Signature Catalog (2.4/5.8 GHz)"),
            (202, 5, 2, "SECRET: Electronic Warfare Jamming Resilience Playbook"),
            (203, 6, 2, "SECRET: Multi-Hop Tactical Mesh Routing Keys (Epoch 42)"),
            (204, 7, 2, "SECRET: Air-Gapped Radar SAR Target Classification Index"),
            (301, 8, 3, "TOP-SECRET: PQC Root Trust Anchor Ceremony"),
            (302, 9, 3, "TOP-SECRET: Strategic Command Continuity Vault Manifest"),
            (303, 10, 3, "TOP-SECRET: Zero-Trust Cross-Domain Guard Policy Matrix"),
            (304, 11, 3, "TOP-SECRET: Quantum-Resilient Satellite Uplink Schedule"),
        ];
        for &(doc_id, cluster_id, clearance, title) in dossiers {
            let mut vec = [0i8; TPIR_DIM];
            for (k, slot) in vec.iter_mut().enumerate() {
                *slot = ((doc_id as usize * 7 + k * 5 + cluster_id as usize * 3) % 120) as i8 - 60;
            }
            let ctitle = CString::new(title).expect("valid title");
            let rc = unsafe {
                tpir_insert_doc(ptr, doc_id, cluster_id, clearance, vec.as_ptr(), ctitle.as_ptr())
            };
            if rc != 0 {
                unsafe { tpir_destroy(ptr) };
                return Err(format!("tpir_insert_doc failed for doc {}", doc_id));
            }
        }
        Ok(Self { ptr })
    }

    pub fn oblivious_search(
        &mut self,
        cluster_id: u32,
        caller_clearance: u32,
    ) -> Result<(bool, u32, u32, i32, String), String> {
        let mut qvec = [0i8; TPIR_DIM];
        let seed_doc = match cluster_id {
            0..=3 => 101 + cluster_id,
            4..=7 => 201 + (cluster_id - 4),
            8..=11 => 301 + (cluster_id - 8),
            _ => 101,
        };
        for (k, slot) in qvec.iter_mut().enumerate() {
            *slot = ((seed_doc as usize * 7 + k * 5 + cluster_id as usize * 3) % 120) as i8 - 60;
        }
        let mut out = TpirResult {
            doc_id: 0,
            clearance_level: 0,
            score: 0,
            title: [0; TPIR_MAX_PAYLOAD],
        };
        let rc = unsafe {
            tpir_oblivious_search(self.ptr, cluster_id % 16, qvec.as_ptr(), caller_clearance, &mut out)
        };
        if rc == 0 {
            let title = unsafe { CStr::from_ptr(out.title.as_ptr()).to_string_lossy().into_owned() };
            Ok((true, out.doc_id, out.clearance_level, out.score, title))
        } else {
            Ok((false, 0, 0, 0, "ACCESS_DENIED_OR_EMPTY_CLUSTER (Clearance Enforced)".to_string()))
        }
    }

    pub fn stats(&self) -> TpirStats {
        let mut st = TpirStats::default();
        unsafe { tpir_get_stats(self.ptr, &mut st) };
        st
    }
}

impl Drop for PirVault {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { tpir_destroy(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

/* ===================== Ternary AI Wrapper ===================== */

pub struct TernaryEngine {
    ptr: *mut TacticalAiCtx,
}

unsafe impl Send for TernaryEngine {}

impl TernaryEngine {
    pub fn new() -> Result<Self, String> {
        let ptr = unsafe { tactical_ai_create() };
        if ptr.is_null() {
            return Err("tactical_ai_create failed".to_string());
        }
        Ok(Self { ptr })
    }

    pub fn classify(&mut self, features: &[f32; TACTICAL_AI_IN_DIM]) -> Result<(TacticalAiResult, String), String> {
        let mut res = TacticalAiResult::default();
        let rc = unsafe { tactical_ai_classify(self.ptr, features.as_ptr(), &mut res) };
        if rc != 0 {
            return Err("tactical_ai_classify failed".to_string());
        }
        let name = unsafe { CStr::from_ptr(tactical_ai_class_name(res.class_id)).to_string_lossy().into_owned() };
        Ok((res, name))
    }

    pub fn classify_raw_frame(&mut self, frame: &TacticalRawFrame) -> Result<(TacticalAiResult, String), String> {
        let mut res = TacticalAiResult::default();
        let rc = unsafe { tactical_ai_classify_raw_frame(self.ptr, frame as *const TacticalRawFrame, &mut res) };
        if rc != 0 {
            return Err(format!("tactical_ai_classify_raw_frame failed (rc={})", rc));
        }
        let name = unsafe { CStr::from_ptr(tactical_ai_class_name(res.class_id)).to_string_lossy().into_owned() };
        Ok((res, name))
    }

    pub fn verify_model_integrity(&self) -> Result<String, String> {
        let mut buf = [0 as c_char; 65];
        let rc = unsafe { tactical_ai_verify_model_integrity(self.ptr, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err("Ternary AI model weight integrity check failed".to_string());
        }
        Ok(unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() })
    }

    pub fn eval_confusion_matrix(&mut self) -> Result<TacticalAiEval, String> {
        let mut ev = TacticalAiEval::default();
        let rc = unsafe { tactical_ai_eval_confusion_matrix(self.ptr, &mut ev) };
        if rc != 0 {
            return Err("tactical_ai_eval_confusion_matrix failed".to_string());
        }
        Ok(ev)
    }

    pub fn verify_bit_exact(&self) -> Result<f64, String> {
        let mut err = 1.0f64;
        let rc = unsafe { tactical_ai_verify_bit_exact(self.ptr, &mut err) };
        if rc != 0 {
            return Err(format!("bit-exact verification failed: max_err={}", err));
        }
        Ok(err)
    }

    pub fn stats(&self) -> TacticalAiStats {
        let mut st = TacticalAiStats::default();
        unsafe { tactical_ai_get_stats(self.ptr, &mut st) };
        st
    }
}

impl Drop for TernaryEngine {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { tactical_ai_destroy(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}

/* ===================== Multi-Clearance VM Fabric Wrapper ===================== */

pub struct VmFabric {
    ptr: *mut FpEngine,
    _backing_path: CString,
    burst_seq: u64,
}

unsafe impl Send for VmFabric {}

pub struct VmBurstSummary {
    pub pages_processed: u32,
    pub corrupt_bytes: u64,
    pub tenant_isolation_blocks: u64,
    pub zpool_hits: u64,
    pub crypto_auth_verified: u64,
    pub latency_ms: f64,
}

impl VmFabric {
    pub fn new(backing_path: &str) -> Result<Self, String> {
        let cpath = CString::new(backing_path).map_err(|e| e.to_string())?;
        let cfg = FpEngineConfig {
            ring_capacity_pages: 1024,
            backpressure_pct: 80,
            hot_lru_capacity: 64,
            zpool_capacity_pages: 256,
            enable_io_uring: 1,
            enable_encryption: 1,
            enable_cross_vm_dedup: 1,
            enable_persistent_reload: 0,
            tier_backing_path: cpath.as_ptr(),
            siv_master_key: ptr::null(),
        };
        let ptr = unsafe { fp_engine_create(&cfg) };
        if ptr.is_null() {
            return Err("fp_engine_create failed".to_string());
        }
        unsafe {
            fp_engine_set_vm_tenant(ptr, 101, 1);
            fp_engine_set_vm_tenant(ptr, 201, 2);
            fp_engine_set_vm_tenant(ptr, 301, 3);
        }
        Ok(Self { ptr, _backing_path: cpath, burst_seq: 0 })
    }

    pub fn run_multi_clearance_burst(&mut self, pages_per_vm: u32) -> Result<VmBurstSummary, String> {
        let t0 = Instant::now();
        let count = pages_per_vm.clamp(4, 64);
        let base_slot = self.burst_seq * 128;
        self.burst_seq += 1;

        let mut page = [0u8; FP_ENGINE_PAGE_SIZE];
        let mut read_back = [0u8; FP_ENGINE_PAGE_SIZE];
        let mut corrupt_bytes = 0u64;

        for i in 0..count {
            for (b_idx, b) in page.iter_mut().enumerate() {
                *b = ((i as usize * 31 + b_idx * 17 + self.burst_seq as usize) & 0xff) as u8;
            }
            let vaddr = (base_slot + i as u64 + 1) * FP_ENGINE_PAGE_SIZE as u64;
            for &vm_id in &[101u32, 201u32, 301u32] {
                if unsafe { fp_engine_evict_cold(self.ptr, vm_id, vaddr, page.as_ptr()) } != 0 {
                    return Err(format!("fp_engine_evict_cold failed for vm {}", vm_id));
                }
            }
            if unsafe { fp_engine_fault_in(self.ptr, 301, vaddr, read_back.as_mut_ptr()) } != 0 {
                return Err("fp_engine_fault_in failed for TOP_SECRET vm 301".to_string());
            }
            for k in 0..FP_ENGINE_PAGE_SIZE {
                if page[k] != read_back[k] {
                    corrupt_bytes += 1;
                }
            }
        }

        let st = self.stats();
        Ok(VmBurstSummary {
            pages_processed: count * 3,
            corrupt_bytes,
            tenant_isolation_blocks: st.tenant_isolation_blocks,
            zpool_hits: st.zpool_hits,
            crypto_auth_verified: st.crypto_auth_verified,
            latency_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    pub fn stats(&self) -> FpEngineStats {
        let mut st = FpEngineStats::default();
        unsafe { fp_engine_get_stats(self.ptr, &mut st) };
        st
    }
}

impl Drop for VmFabric {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { fp_engine_destroy(self.ptr) };
            self.ptr = ptr::null_mut();
        }
    }
}
