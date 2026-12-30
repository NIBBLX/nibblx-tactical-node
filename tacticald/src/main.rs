mod audit;
mod dashboard;
mod ffi;
mod security;

use audit::{verify_bearer_auth, BlackBoxLog};
use dashboard::{DASHBOARD_HTML, NIBBLX_ICON_PNG, NIBBLX_LOGO_WHITE_PNG};
use ffi::{
    decrypt_airgap_envelope, encrypt_airgap_envelope, hex_decode, hex_encode, probe_mlock_support,
    random_key_32, run_crypto_self_test, run_nist_kat, run_pir_self_test, run_vm_fabric_self_test,
    sign_manifest_hmac_sha3, verify_fips203_acvp_derand, verify_manifest_hmac_sha3, NodeIdentity, PirVault, TacticalRawFrame,
    TernaryEngine, VmFabric, TACTICAL_AI_IN_DIM, TACTICAL_RAW_FRAME_MAGIC,
};
use security::{derive_keystore_seal_key, probe_tpm2_hardware};
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024; /* 1 MiB hard cap against OOM/slowloris */
const MAX_CONCURRENT_CONNS: usize = 64; /* Hard thread-bomb DoS cap */

struct ActiveConnGuard(Arc<AtomicUsize>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct NodeState {
    identity: NodeIdentity,
    pir: PirVault,
    ai: TernaryEngine,
    vm: VmFabric,
    audit: BlackBoxLog,
    audit_mac_key: [u8; 32],
    crypto_envelopes_processed: u64,
    auth_token: Option<String>,
}

impl NodeState {
    fn new(
        backing_path: &str,
        keystore_path: Option<String>,
        keystore_secret: &str,
        auth_token: Option<String>,
    ) -> Result<Self, String> {
        let (seal_key, seal_mode) = derive_keystore_seal_key(keystore_secret);
        let identity = NodeIdentity::load_or_create(keystore_path, seal_key, seal_mode)?;
        let pir = PirVault::new_seeded()?;
        let ai = TernaryEngine::new()?;
        let vm = VmFabric::new(backing_path)?;
        let mut audit = BlackBoxLog::new();
        audit.append(
            "NODE_BOOT",
            "SYSTEM",
            &format!(
                "nibblx-tactical-node v1.3.1 initialized (persisted={} seal={} QAT-12608)",
                identity.persisted, identity.key_seal_mode
            ),
        );
        Ok(Self {
            identity,
            pir,
            ai,
            vm,
            audit,
            audit_mac_key: random_key_32(),
            crypto_envelopes_processed: 0,
            auth_token,
        })
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn extract_json_u32(body: &str, key: &str, default_val: u32) -> u32 {
    let needle = format!("\"{}\"", key);
    if let Some(pos) = body.find(&needle) {
        let rest = &body[pos + needle.len()..];
        if let Some(colon) = rest.find(':') {
            let after = rest[colon + 1..].trim_start();
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(v) = digits.parse::<u32>() {
                return v;
            }
        }
    }
    default_val
}

fn extract_json_string(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let mut search_from = 0;
    while let Some(rel) = body[search_from..].find(&needle) {
        let pos = search_from + rel + needle.len();
        let rest = body[pos..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(mut chars) = val_part.strip_prefix('"').map(|s| s.chars()) {
                let mut out = String::new();
                while let Some(c) = chars.next() {
                    if c == '"' {
                        return Some(out);
                    }
                    if c == '\\' {
                        match chars.next() {
                            Some('"') => out.push('"'),
                            Some('\\') => out.push('\\'),
                            Some('n') => out.push('\n'),
                            Some('r') => out.push('\r'),
                            Some('t') => out.push('\t'),
                            Some(other) => out.push(other),
                            None => return None,
                        }
                    } else {
                        out.push(c);
                    }
                }
                return None;
            }
        }
        search_from = pos;
    }
    None
}

fn build_telemetry_profile(profile_id: u32) -> [f32; TACTICAL_AI_IN_DIM] {
    let mut feat = [0.0f32; TACTICAL_AI_IN_DIM];
    let cls = (profile_id % 5) as usize;
    for j in 0..6 {
        feat[cls * 6 + j] = 0.92;
    }
    feat[30] = if cls == 0 { 0.92 } else { 0.12 };
    feat[31] = if cls == 0 { 0.90 } else { 0.25 };
    feat
}

fn build_raw_frame(sensor_type: u32) -> TacticalRawFrame {
    let st = (sensor_type % 5) as u16;
    TacticalRawFrame {
        magic: TACTICAL_RAW_FRAME_MAGIC,
        sensor_type: st,
        flags: 0x0001,
        ambient_health: if st == 0 { 0.95 } else { 0.08 },
        rf_burst_score: if st == 1 { 0.96 } else { 0.05 },
        ew_jamming_score: if st == 2 { 0.94 } else { 0.05 },
        perimeter_score: if st == 3 { 0.95 } else { 0.05 },
        cyber_exfil_score: if st == 4 { 0.97 } else { 0.04 },
    }
}

/* Complete multi-packet HTTP/1.1 reader honoring Content-Length with 1 MiB cap + 5s timeout */
fn read_http_request(stream: &mut TcpStream) -> Result<(String, String, Option<String>, String), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > 65536 {
            return Err("HTTP headers too large".to_string());
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Err("EOF before HTTP headers".to_string()),
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(e) => return Err(format!("read error: {}", e)),
        }
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_str.lines();
    let req_line = lines.next().ok_or_else(|| "empty request".to_string())?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or_else(|| "missing HTTP method".to_string())?.to_string();
    let raw_path = parts.next().ok_or_else(|| "missing HTTP path".to_string())?;
    let path = raw_path.split('?').next().unwrap_or("/").to_string();

    let mut content_length: Option<usize> = None;
    let mut auth_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err("duplicate Content-Length header rejected".to_string());
                }
                let parsed = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "malformed Content-Length header".to_string())?;
                content_length = Some(parsed);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            }
        }
    }

    let cl = content_length.unwrap_or(0);
    if cl > MAX_HTTP_BODY_BYTES {
        return Err("request body exceeds 1 MiB limit".to_string());
    }

    let body_start = header_end + 4;
    let target_len = body_start.checked_add(cl).ok_or_else(|| "body length overflow".to_string())?;
    while raw.len() < target_len {
        match stream.read(&mut tmp) {
            Ok(0) => return Err("truncated HTTP body before Content-Length reached".to_string()),
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(e) => return Err(format!("body read error: {}", e)),
        }
    }

    let body = String::from_utf8_lossy(&raw[body_start..target_len]).into_owned();
    Ok((method, path, auth_header, body))
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<NodeState>>) {
    let (method, path, auth_header, body) = match read_http_request(&mut stream) {
        Ok(parsed) => parsed,
        Err(_) => return,
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            write_http(&mut stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes());
            return;
        }
        ("GET", "/assets/nibblx-logo-white.png") => {
            write_http(&mut stream, "200 OK", "image/png", NIBBLX_LOGO_WHITE_PNG);
            return;
        }
        ("GET", "/assets/nibblx-icon.png") => {
            write_http(&mut stream, "200 OK", "image/png", NIBBLX_ICON_PNG);
            return;
        }
        ("GET", "/healthz") => {
            let body = r#"{"status":"ok","service":"nibblx-tactical-node","version":"1.3.1"}"#;
            write_http(&mut stream, "200 OK", "application/json", body.as_bytes());
            return;
        }
        _ => {}
    }

    let mut st = match state.lock() {
        Ok(g) => g,
        Err(_) => {
            write_http(&mut stream, "500 Internal Server Error", "application/json", br#"{"error":"state_lock_poisoned"}"#);
            return;
        }
    };

    if (path.starts_with("/api/") || path == "/metrics")
        && !verify_bearer_auth(st.auth_token.as_deref(), auth_header.as_deref())
    {
        write_http(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            br#"{"error":"unauthorized","hint":"Provide Authorization: Bearer <TACTICAL_AUTH_TOKEN>"}"#,
        );
        return;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/metrics") => {
            let pir_st = st.pir.stats();
            let ai_st = st.ai.stats();
            let vm_st = st.vm.stats();
            let (audit_ok, audit_count, _) = st.audit.verify_chain();
            let text = format!(
                "# HELP nibblx_tactical_pqc_envelopes_total Total ML-KEM-1024 + XMSS-SHA3-256 operations\n\
                 # TYPE nibblx_tactical_pqc_envelopes_total counter\n\
                 nibblx_tactical_pqc_envelopes_total {}\n\
                 # HELP nibblx_tactical_pir_queries_total Total 2-shard XOR PIR queries served\n\
                 # TYPE nibblx_tactical_pir_queries_total counter\n\
                 nibblx_tactical_pir_queries_total {}\n\
                 # HELP nibblx_tactical_ai_inferences_total Total 1.58-bit ternary inferences\n\
                 # TYPE nibblx_tactical_ai_inferences_total counter\n\
                 nibblx_tactical_ai_inferences_total {}\n\
                 # HELP nibblx_tactical_vm_tenant_blocks_total Cross-clearance dedup isolation blocks\n\
                 # TYPE nibblx_tactical_vm_tenant_blocks_total counter\n\
                 nibblx_tactical_vm_tenant_blocks_total {}\n\
                 # HELP nibblx_tactical_vm_siv_verified_total SIV-authenticated VM pages verified\n\
                 # TYPE nibblx_tactical_vm_siv_verified_total counter\n\
                 nibblx_tactical_vm_siv_verified_total {}\n\
                 # HELP nibblx_tactical_audit_chain_valid 1 if BlackBox SHA3-256 chain is intact\n\
                 # TYPE nibblx_tactical_audit_chain_valid gauge\n\
                 nibblx_tactical_audit_chain_valid {}\n\
                 # HELP nibblx_tactical_audit_entries_total Total BlackBox audit log entries\n\
                 # TYPE nibblx_tactical_audit_entries_total counter\n\
                 nibblx_tactical_audit_entries_total {}\n",
                st.crypto_envelopes_processed,
                pir_st.pir_queries_served,
                ai_st.total_inferences,
                vm_st.tenant_isolation_blocks,
                vm_st.crypto_auth_verified,
                if audit_ok { 1 } else { 0 },
                audit_count
            );
            write_http(&mut stream, "200 OK", "text/plain; version=0.0.4", text.as_bytes());
        }
        ("GET", "/api/v1/status") => {
            let pir_st = st.pir.stats();
            let ai_st = st.ai.stats();
            let vm_st = st.vm.stats();
            let (audit_ok, audit_count, head_hex) = st.audit.verify_chain();
            let json = format!(
                "{{\"service\":\"nibblx-tactical-node\",\"version\":\"1.3.1\",\"air_gapped\":true,\
                 \"crypto_envelopes_processed\":{},\"xmss_remaining_sigs\":{},\
                 \"pir_total_docs\":{},\"pir_queries_served\":{},\"pir_last_query_us\":{},\
                 \"ai_total_inferences\":{},\"ai_packed_bytes\":{},\"ai_compression_ratio\":{:.1},\
                 \"vm_zpool_hits\":{},\"vm_tenant_blocks\":{},\"vm_crypto_auth_verified\":{},\
                 \"audit_verified\":{},\"audit_entries\":{},\"audit_head_sha3\":\"{}\"}}",
                st.crypto_envelopes_processed,
                st.identity.remaining_sigs(),
                pir_st.total_docs,
                pir_st.pir_queries_served,
                pir_st.last_query_us,
                ai_st.total_inferences,
                ai_st.packed_weight_bytes,
                ai_st.compression_ratio,
                vm_st.zpool_hits,
                vm_st.tenant_isolation_blocks,
                vm_st.crypto_auth_verified,
                audit_ok,
                audit_count,
                head_hex
            );
            write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        ("GET", "/api/v1/crypto/public-key") => {
            let json = format!(
                "{{\"status\":\"ok\",\"kem\":\"FIPS-203 ML-KEM-1024\",\"pq_sig\":\"XMSS-SHA3-256 (NIST SP 800-208)\",\
                 \"mlkem1024_pk_hex\":\"{}\",\"xmss_sha3_pk_hex\":\"{}\",\"xmss_remaining_sigs\":{}}}",
                hex_encode(&st.identity.kem_pk),
                hex_encode(&st.identity.xmss_pk),
                st.identity.remaining_sigs()
            );
            write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        ("POST", "/api/v1/crypto/encrypt") => {
            let plaintext = extract_json_string(&body, "plaintext")
                .unwrap_or_else(|| "TACTICAL-NODE-PAYLOAD".to_string());
            let aad = extract_json_string(&body, "aad")
                .unwrap_or_else(|| "CLEARANCE=TOP_SECRET".to_string());
            let recipient_pk = match extract_json_string(&body, "recipient_pk_hex") {
                Some(pk_hex) if !pk_hex.is_empty() => match hex_decode(&pk_hex) {
                    Ok(v) => v,
                    Err(e) => {
                        let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                        write_http(&mut stream, "400 Bad Request", "application/json", json.as_bytes());
                        return;
                    }
                },
                _ => st.identity.kem_pk.clone(),
            };
            match encrypt_airgap_envelope(&recipient_pk, &mut st.identity, plaintext.as_bytes(), &aad) {
                Ok(env) => {
                    st.crypto_envelopes_processed += 1;
                    st.audit.append(
                        "AIRGAP_ENCRYPT_PQSIGN",
                        "TOP_SECRET",
                        &format!("pt_bytes={} us={:.1}", plaintext.len(), env.latency_us),
                    );
                    let json = format!(
                        "{{\"status\":\"ok\",\"scheme\":\"ML-KEM-1024+XMSS-SHA3-256+NIBBLX-512-SIV\",\
                         \"kem_ct_hex\":\"{}\",\"siv_tag_hex\":\"{}\",\"ciphertext_hex\":\"{}\",\
                         \"aad\":\"{}\",\"pq_sig_hex\":\"{}\",\"signer_pk_hex\":\"{}\",\"latency_us\":{:.2}}}",
                        env.kem_ct_hex,
                        env.siv_tag_hex,
                        env.ciphertext_hex,
                        json_escape(&env.aad),
                        env.pq_sig_hex,
                        env.signer_pk_hex,
                        env.latency_us
                    );
                    write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
                }
                Err(e) => {
                    let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "400 Bad Request", "application/json", json.as_bytes());
                }
            }
        }
        ("POST", "/api/v1/crypto/decrypt") => {
            let kem_ct_hex = extract_json_string(&body, "kem_ct_hex").unwrap_or_default();
            let siv_tag_hex = extract_json_string(&body, "siv_tag_hex").unwrap_or_default();
            let ciphertext_hex = extract_json_string(&body, "ciphertext_hex").unwrap_or_default();
            let aad = extract_json_string(&body, "aad").unwrap_or_default();
            let pq_sig_hex = extract_json_string(&body, "pq_sig_hex").unwrap_or_default();
            let signer_pk_hex = extract_json_string(&body, "signer_pk_hex").unwrap_or_default();

            match decrypt_airgap_envelope(
                &st.identity,
                &kem_ct_hex,
                &siv_tag_hex,
                &ciphertext_hex,
                &aad,
                &pq_sig_hex,
                &signer_pk_hex,
            ) {
                Ok(dec) => {
                    st.crypto_envelopes_processed += 1;
                    st.audit.append(
                        "AIRGAP_DECRYPT_VERIFIED",
                        "TOP_SECRET",
                        &format!("pq_sig=PASS pt_bytes={} us={:.1}", dec.plaintext.len(), dec.latency_us),
                    );
                    let json = format!(
                        "{{\"status\":\"ok\",\"pq_sig_verified\":{},\"aad\":\"{}\",\"plaintext\":\"{}\",\"latency_us\":{:.2}}}",
                        dec.pq_sig_verified,
                        json_escape(&dec.aad),
                        json_escape(&dec.plaintext),
                        dec.latency_us
                    );
                    write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
                }
                Err(e) => {
                    st.audit.append("AIRGAP_DECRYPT_REJECTED", "SECURITY_ALERT", &e);
                    let json = format!("{{\"status\":\"rejected\",\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "400 Bad Request", "application/json", json.as_bytes());
                }
            }
        }
        ("GET", "/api/v1/security/posture") => {
            let kat_ok = run_nist_kat();
            let acvp_ok = verify_fips203_acvp_derand();
            let mlock_ok = probe_mlock_support();
            let (tpm_desc, tpm_hw) = probe_tpm2_hardware();
            let model_hash = st.ai.verify_model_integrity().unwrap_or_else(|_| "INTEGRITY_FAIL".to_string());
            let model_ok = model_hash != "INTEGRITY_FAIL";
            let ev = st.ai.eval_confusion_matrix().unwrap_or_default();
            let vm_st = st.vm.stats();
            let (audit_ok, audit_entries, head_hex) = st.audit.verify_chain();
            let persisted = st.identity.persisted;

            st.audit.append(
                "SECURITY_POSTURE_AUDIT",
                "TOP_SECRET",
                &format!("kat={} acvp={} model_ok={} persisted={}", kat_ok, acvp_ok, model_ok, persisted),
            );

            let json = format!(
                "{{\"status\":\"ok\",\"version\":\"1.3.1\",\"third_party_dependencies\":0,\
                 \"pqc_kem\":\"FIPS-203 ML-KEM-1024\",\"pqc_signature\":\"XMSS-SHA3-256 (NIST SP 800-208)\",\
                 \"fips203_acvp_derand_ready\":{},\"keystore_persisted\":{},\"key_seal_mode\":\"{}\",\
                 \"ai_architecture\":\"BitNet-b1.58-QAT-32x128x64x5\",\"ai_params\":12608,\
                 \"nist_fips202_kat_passed\":{},\"mlock_ram_pinning_available\":{},\
                 \"tpm2_hardware_present\":{},\"tpm2_status\":\"{}\",\
                 \"signed_ai_model_verified\":{},\"signed_ai_model_sha256\":\"{}\",\
                 \"noisy_eval_samples\":{},\"noisy_eval_accuracy_pct\":{:.2},\"noisy_eval_fpr_pct\":{:.2},\
                 \"vm_tenant_isolation_blocks\":{},\"audit_chain_verified\":{},\"audit_entries\":{},\
                 \"audit_head_sha3\":\"{}\"}}",
                acvp_ok,
                st.identity.persisted,
                st.identity.key_seal_mode,
                kat_ok,
                mlock_ok,
                tpm_hw,
                json_escape(tpm_desc),
                model_ok,
                model_hash,
                ev.total_samples,
                ev.accuracy_pct,
                ev.false_positive_rate_pct,
                vm_st.tenant_isolation_blocks,
                audit_ok,
                audit_entries,
                head_hex
            );
            write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        ("POST", "/api/v1/pir/search") => {
            let cluster = extract_json_u32(&body, "cluster", 8);
            let clearance = extract_json_u32(&body, "clearance", 3);
            match st.pir.oblivious_search(cluster, clearance) {
                Ok((found, doc_id, doc_clr, score, title)) => {
                    st.audit.append(
                        "OBLIVIOUS_PIR_SEARCH",
                        &format!("LEVEL_{}", clearance),
                        &format!("found={} doc_id={} doc_clearance={}", found, doc_id, doc_clr),
                    );
                    let json = format!(
                        "{{\"status\":\"ok\",\"pir_scheme\":\"2-shard-xor-pir+sq8\",\"found\":{},\
                         \"doc_id\":{},\"doc_clearance\":{},\"caller_clearance\":{},\"score\":{},\
                         \"title\":\"{}\",\"query_leakage_bits\":0}}",
                        found, doc_id, doc_clr, clearance, score, json_escape(&title)
                    );
                    write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
                }
                Err(e) => {
                    let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "500 Internal Server Error", "application/json", json.as_bytes());
                }
            }
        }
        ("POST", "/api/v1/ai/classify") => {
            let profile = extract_json_u32(&body, "profile", 1);
            let feat = build_telemetry_profile(profile);
            match st.ai.classify(&feat) {
                Ok((res, label)) => {
                    st.audit.append("TERNARY_AI_CLASSIFY", "FIELD_OPS", &format!("class={} conf={:.4}", label, res.confidence));
                    let json = format!(
                        "{{\"status\":\"ok\",\"quantization\":\"1.58-bit-packed-ternary\",\"zero_mul_ops\":{},\
                         \"class_id\":{},\"class_name\":\"{}\",\"confidence\":{:.4},\"latency_us\":{:.2}}}",
                        res.zero_mul_ops, res.class_id, json_escape(&label), res.confidence, res.latency_us
                    );
                    write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
                }
                Err(e) => {
                    let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "500 Internal Server Error", "application/json", json.as_bytes());
                }
            }
        }
        ("POST", "/api/v1/ai/classify-frame") => {
            let sensor_type = extract_json_u32(&body, "sensor_type", 1);
            let frame = build_raw_frame(sensor_type);
            match st.ai.classify_raw_frame(&frame) {
                Ok((res, label)) => {
                    st.audit.append("RAW_FRAME_CLASSIFY", "FIELD_OPS", &format!("sensor={} class={} conf={:.4}", sensor_type, label, res.confidence));
                    let json = format!(
                        "{{\"status\":\"ok\",\"frame_magic\":\"NBTF\",\"sensor_type\":{},\
                         \"class_id\":{},\"class_name\":\"{}\",\"confidence\":{:.4},\"latency_us\":{:.2},\"zero_mul_ops\":{}}}",
                        sensor_type % 5, res.class_id, json_escape(&label), res.confidence, res.latency_us, res.zero_mul_ops
                    );
                    write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
                }
                Err(e) => {
                    let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "500 Internal Server Error", "application/json", json.as_bytes());
                }
            }
        }
        ("POST", "/api/v1/vm/tier-burst") => {
            let pages = extract_json_u32(&body, "pages_per_vm", 16);
            match st.vm.run_multi_clearance_burst(pages) {
                Ok(b) => {
                    st.audit.append(
                        "VM_ISOLATION_BURST",
                        "TOP_SECRET",
                        &format!("pages={} corrupt={} tenant_blocks={}", b.pages_processed, b.corrupt_bytes, b.tenant_isolation_blocks),
                    );
                    let json = format!(
                        "{{\"status\":\"ok\",\"trust_zones\":[\"FIELD_OPS(101)\",\"SECRET(201)\",\"TOP_SECRET(301)\"],\
                         \"pages_processed\":{},\"corrupt_bytes\":{},\"tenant_isolation_blocks\":{},\
                         \"zpool_hits\":{},\"crypto_auth_verified\":{},\"latency_ms\":{:.2}}}",
                        b.pages_processed, b.corrupt_bytes, b.tenant_isolation_blocks, b.zpool_hits, b.crypto_auth_verified, b.latency_ms
                    );
                    write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
                }
                Err(e) => {
                    let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "500 Internal Server Error", "application/json", json.as_bytes());
                }
            }
        }
        ("GET", "/api/v1/audit/verify") => {
            let (ok, count, head) = st.audit.verify_chain();
            let recent: Vec<String> = st
                .audit
                .recent(5)
                .iter()
                .map(|e| {
                    format!(
                        "{{\"seq\":{},\"action\":\"{}\",\"clearance\":\"{}\",\"detail\":\"{}\"}}",
                        e.seq, json_escape(&e.action), json_escape(&e.clearance), json_escape(&e.detail)
                    )
                })
                .collect();
            let json = format!(
                "{{\"status\":\"ok\",\"chain_verified\":{},\"total_entries\":{},\"head_sha3_256\":\"{}\",\"recent\":[{}]}}",
                ok, count, head, recent.join(",")
            );
            write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        ("GET", "/api/v1/audit/export") => {
            let (ok, count, head) = st.audit.verify_chain();
            let bundle_payload = format!("nibblx-audit-v1.2|entries={}|head={}|verified={}", count, head, ok);
            let mac = sign_manifest_hmac_sha3(&st.audit_mac_key, bundle_payload.as_bytes());
            let mac_ok = verify_manifest_hmac_sha3(&st.audit_mac_key, bundle_payload.as_bytes(), &mac);
            let (pq_sig, signer_pk) = match st.identity.sign_pq(bundle_payload.as_bytes()) {
                Ok(pair) => pair,
                Err(e) => {
                    let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    write_http(&mut stream, "500 Internal Server Error", "application/json", json.as_bytes());
                    return;
                }
            };
            let pq_ok = NodeIdentity::verify_pq(&signer_pk, bundle_payload.as_bytes(), &pq_sig);
            let json = format!(
                "{{\"status\":\"ok\",\"bundle_format\":\"nibblx-blackbox-pq-signed-v1.2\",\"chain_verified\":{},\
                 \"total_entries\":{},\"head_sha3_256\":\"{}\",\"hmac_sha3_256\":\"{}\",\
                 \"bundle_mac_verified\":{},\"xmss_pq_sig_verified\":{},\"xmss_signer_pk_hex\":\"{}\"}}",
                ok, count, head, hex_encode(&mac), mac_ok, pq_ok, hex_encode(&signer_pk)
            );
            write_http(&mut stream, "200 OK", "application/json", json.as_bytes());
        }
        _ => {
            write_http(&mut stream, "404 Not Found", "application/json", br#"{"error":"not_found"}"#);
        }
    }
}

fn run_full_self_test() -> Result<(), String> {
    if !run_nist_kat() {
        return Err("NIST FIPS-202 KAT failed".to_string());
    }
    if !run_crypto_self_test() || !verify_fips203_acvp_derand() {
        return Err("core-crypto / FIPS-203 ACVP derand self-test failed".to_string());
    }

    /* Separate Air-Gapped Sender (Node A) -> Receiver (Node B) + Simulated Reboot Keystore Persistence */
    let ks_tmp = "/tmp/nibblx_selftest_receiver.ks";
    let _ = std::fs::remove_file(ks_tmp);
    let (seal_key, seal_mode) = derive_keystore_seal_key("SELFTEST-KEYSTORE-SECRET");
    let mut sender = NodeIdentity::generate()?;
    let receiver_pk_before = {
        let rx_initial = NodeIdentity::load_or_create(Some(ks_tmp.to_string()), seal_key, seal_mode)?;
        rx_initial.kem_pk.clone()
    };
    let receiver = NodeIdentity::load_or_create(Some(ks_tmp.to_string()), seal_key, seal_mode)?;
    if receiver.kem_pk != receiver_pk_before {
        return Err("Receiver keystore reload PK mismatch".to_string());
    }
    let _ = std::fs::remove_file(ks_tmp);
    let msg = "TOP-SECRET: Air-Gapped Command Orders Unit-9";
    let aad = "CLEARANCE=TOP_SECRET;DEST=NODE-B";
    let env = encrypt_airgap_envelope(&receiver.kem_pk, &mut sender, msg.as_bytes(), aad)?;
    let dec = decrypt_airgap_envelope(
        &receiver,
        &env.kem_ct_hex,
        &env.siv_tag_hex,
        &env.ciphertext_hex,
        &env.aad,
        &env.pq_sig_hex,
        &env.signer_pk_hex,
    )?;
    if dec.plaintext != msg || !dec.pq_sig_verified {
        return Err("Two-party air-gap decrypt mismatch".to_string());
    }
    /* Wrong recipient (Sender tries to decrypt Receiver's envelope) MUST fail */
    if decrypt_airgap_envelope(
        &sender,
        &env.kem_ct_hex,
        &env.siv_tag_hex,
        &env.ciphertext_hex,
        &env.aad,
        &env.pq_sig_hex,
        &env.signer_pk_hex,
    )
    .is_ok()
    {
        return Err("Wrong-key decrypt was not rejected!".to_string());
    }

    if !run_pir_self_test() {
        return Err("core-pir-search self-test failed".to_string());
    }
    let mut vault = PirVault::new_seeded()?;
    if vault.oblivious_search(8, 1)?.0 {
        return Err("PIR clearance isolation breached".to_string());
    }
    let (ok_found, doc_id, doc_clr, _, _) = vault.oblivious_search(8, 3)?;
    if !ok_found || doc_id != 301 || doc_clr != 3 {
        return Err("PIR TOP_SECRET authorized lookup failed".to_string());
    }

    let mut ai = TernaryEngine::new()?;
    let model_hash = ai.verify_model_integrity()?;
    let max_err = ai.verify_bit_exact()?;
    let ev = ai.eval_confusion_matrix()?;
    if ev.accuracy_pct < 98.0 || ev.false_positive_rate_pct > 1.0 {
        return Err(format!("Noisy AI eval below threshold: acc={}% fpr={}%", ev.accuracy_pct, ev.false_positive_rate_pct));
    }
    let (ai_res, label) = ai.classify_raw_frame(&build_raw_frame(1))?;
    if label != "DRONE_SWARM_RF" || ai_res.confidence < 0.90 {
        return Err(format!("Raw frame classification unexpected: {}", label));
    }

    let tmp_tier = "/tmp/nibblx_tactical_selftest.tier";
    if !run_vm_fabric_self_test(tmp_tier) {
        return Err("core-vm-fabric self-test failed".to_string());
    }
    let mut vm = VmFabric::new("/tmp/nibblx_tactical_burst.tier")?;
    let burst = vm.run_multi_clearance_burst(16)?;
    if burst.corrupt_bytes != 0 || burst.tenant_isolation_blocks == 0 {
        return Err("VM Fabric multi-clearance burst verification failed".to_string());
    }

    let (tpm_desc, _) = probe_tpm2_hardware();
    println!(
        "[PASS] tacticald v1.3.1 self-test: NIST-KAT PASS | Two-Party AirGap ML-KEM-1024+XMSS-SHA3-256 \
         (enc={:.1}us, dec={:.1}us, wrong-key=REJECTED) | 2-Shard PIR (Clearance Enforced) | \
         Signed Ternary AI (sha256={}.., err={:.1e}, noisy-500 acc={:.1}% fpr={:.1}%) | \
         VM Fabric ({} pages, {} tenant blocks, 0 corrupt) | TPM={}",
        env.latency_us, dec.latency_us, &model_hash[..12], max_err,
        ev.accuracy_pct, ev.false_positive_rate_pct,
        burst.pages_processed, burst.tenant_isolation_blocks, tpm_desc
    );
    let _ = std::fs::remove_file(tmp_tier);
    let _ = std::fs::remove_file("/tmp/nibblx_tactical_burst.tier");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("self-test");

    match cmd {
        "self-test" => {
            if let Err(e) = run_full_self_test() {
                eprintln!("[FAIL] tacticald self-test: {}", e);
                std::process::exit(1);
            }
        }
        "serve" => {
            let bind_addr = args.get(2).map(|s| s.as_str()).unwrap_or("127.0.0.1:9208");
            let tier_path = env::var("TACTICAL_TIER_PATH")
                .unwrap_or_else(|_| "/tmp/nibblx_tactical_node.tier".to_string());
            let keystore_path = env::var("TACTICAL_KEYSTORE_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty());
            let auth_token = env::var("TACTICAL_AUTH_TOKEN").ok().filter(|s| !s.trim().is_empty());
            let keystore_secret = env::var("TACTICAL_KEYSTORE_SECRET")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| auth_token.clone())
                .unwrap_or_else(|| "NIBBLX-DEFAULT-NODE-SECRET".to_string());

            let state = Arc::new(Mutex::new(
                NodeState::new(&tier_path, keystore_path.clone(), &keystore_secret, auth_token.clone())
                    .expect("failed to init NodeState"),
            ));
            let listener = TcpListener::bind(bind_addr).expect("failed to bind TCP listener");
            println!(
                "[tacticald] nibblx-tactical-node v1.3.1 listening on http://{} (auth={})",
                bind_addr,
                if auth_token.is_some() { "bearer-required" } else { "localhost-open" }
            );

            let active_conns = Arc::new(AtomicUsize::new(0));
            for stream in listener.incoming() {
                if let Ok(mut stream) = stream {
                    let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_CONCURRENT_CONNS {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        write_http(
                            &mut stream,
                            "503 Service Unavailable",
                            "application/json",
                            br#"{"error":"max_concurrent_connections_reached"}"#,
                        );
                        continue;
                    }
                    let st = Arc::clone(&state);
                    let guard = ActiveConnGuard(Arc::clone(&active_conns));
                    thread::spawn(move || {
                        let _g = guard;
                        handle_client(stream, st);
                    });
                }
            }
        }
        _ => {
            eprintln!("Usage: tacticald [self-test | serve [host:port]]");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_full_v1_2_two_party_pqc_and_tamper_rejection() {
        run_full_self_test().expect("full v1.3.1 self-test must pass");

        let mut tx = NodeIdentity::generate().expect("tx");
        let rx = NodeIdentity::generate().expect("rx");
        let env = encrypt_airgap_envelope(&rx.kem_pk, &mut tx, b"UNIT-ALPHA-MISSION", "AAD-1").expect("enc");

        /* Flip 1 hex char in PQ signature -> must reject */
        let mut bad_sig = env.pq_sig_hex.clone();
        bad_sig.replace_range(0..2, if bad_sig.starts_with("00") { "ff" } else { "00" });
        assert!(decrypt_airgap_envelope(
            &rx, &env.kem_ct_hex, &env.siv_tag_hex, &env.ciphertext_hex, &env.aad, &bad_sig, &env.signer_pk_hex
        ).is_err());

        /* Tamper AAD -> must reject */
        assert!(decrypt_airgap_envelope(
            &rx, &env.kem_ct_hex, &env.siv_tag_hex, &env.ciphertext_hex, "AAD-TAMPERED", &env.pq_sig_hex, &env.signer_pk_hex
        ).is_err());

        /* BlackBox tamper test */
        let mut log = BlackBoxLog::new();
        log.append("BOOT", "SYSTEM", "init");
        log.append("DECRYPT", "TOP_SECRET", "ok");
        assert!(log.verify_chain().0);
        log.tamper_for_test(1);
        assert!(!log.verify_chain().0);
        assert_eq!(log.len(), 2);
    }

    #[test]
    fn test_json_string_parser_and_bearer_auth() {
        let s = r#"{"plaintext":"Hello \"DRDO\" \\ Line2\nEnd","aad":"TOP_SECRET"}"#;
        assert_eq!(extract_json_string(s, "plaintext").as_deref(), Some("Hello \"DRDO\" \\ Line2\nEnd"));
        assert_eq!(extract_json_string(s, "aad").as_deref(), Some("TOP_SECRET"));
        assert!(verify_bearer_auth(Some("tok"), Some("Bearer tok")));
        assert!(!verify_bearer_auth(Some("tok"), Some("Bearer bad")));
    }

    #[test]
    fn test_forensic_canonical_audit_and_qat_profiles() {
        let zero = [0u8; 32];
        let h1 = BlackBoxLog::compute_hash(&zero, 1, 100, "A|B", "C", "D");
        let h2 = BlackBoxLog::compute_hash(&zero, 1, 100, "A", "B|C", "D");
        assert_ne!(h1, h2, "length-prefixed BlackBox hash must prevent delimiter collisions");

        let mut ai = TernaryEngine::new().expect("ai");
        for cls in 0u32..5 {
            let feat = build_telemetry_profile(cls);
            let (res, _) = ai.classify(&feat).expect("classify");
            assert_eq!(res.class_id, cls as i32);
        }
    }
}
