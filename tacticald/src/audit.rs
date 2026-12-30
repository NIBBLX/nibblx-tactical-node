use crate::ffi::{ct_eq, hex_encode, sha3_256};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RETAINED_ENTRIES: usize = 65_536;

#[derive(Clone)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_s: u64,
    pub action: String,
    pub clearance: String,
    pub detail: String,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
}

pub struct BlackBoxLog {
    entries: VecDeque<AuditEntry>,
    base_seq: u64,
    base_prev_hash: [u8; 32],
    total_entries: u64,
    head_hash: [u8; 32],
}

impl BlackBoxLog {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            base_seq: 1,
            base_prev_hash: [0u8; 32],
            total_entries: 0,
            head_hash: [0u8; 32],
        }
    }

    /* Canonical length-prefixed SHA3-256 hash: immune to delimiter-collision attacks */
    pub fn compute_hash(
        prev_hash: &[u8; 32],
        seq: u64,
        timestamp_s: u64,
        action: &str,
        clearance: &str,
        detail: &str,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64 + 12 + action.len() + clearance.len() + detail.len());
        buf.extend_from_slice(b"NIBBLX-BB-V1.3.1");
        buf.extend_from_slice(prev_hash);
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&timestamp_s.to_be_bytes());
        buf.extend_from_slice(&(action.len() as u32).to_be_bytes());
        buf.extend_from_slice(action.as_bytes());
        buf.extend_from_slice(&(clearance.len() as u32).to_be_bytes());
        buf.extend_from_slice(clearance.as_bytes());
        buf.extend_from_slice(&(detail.len() as u32).to_be_bytes());
        buf.extend_from_slice(detail.as_bytes());
        sha3_256(&buf)
    }

    pub fn append(&mut self, action: &str, clearance: &str, detail: &str) -> &AuditEntry {
        self.total_entries += 1;
        let seq = self.total_entries;
        let timestamp_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev_hash = self.head_hash;
        let entry_hash =
            Self::compute_hash(&prev_hash, seq, timestamp_s, action, clearance, detail);
        self.head_hash = entry_hash;

        if self.entries.len() >= MAX_RETAINED_ENTRIES {
            if let Some(evicted) = self.entries.pop_front() {
                self.base_prev_hash = evicted.entry_hash;
                self.base_seq = evicted.seq + 1;
            }
        }

        self.entries.push_back(AuditEntry {
            seq,
            timestamp_s,
            action: action.to_string(),
            clearance: clearance.to_string(),
            detail: detail.to_string(),
            prev_hash,
            entry_hash,
        });
        self.entries.back().expect("just pushed")
    }

    pub fn verify_chain(&self) -> (bool, usize, String) {
        let mut expected_prev = self.base_prev_hash;
        let mut expected_seq = self.base_seq;
        for (idx, e) in self.entries.iter().enumerate() {
            if e.seq != expected_seq {
                return (false, idx, hex_encode(&self.head_hash));
            }
            if !ct_eq(&e.prev_hash, &expected_prev) {
                return (false, idx, hex_encode(&self.head_hash));
            }
            let recomputed = Self::compute_hash(
                &e.prev_hash,
                e.seq,
                e.timestamp_s,
                &e.action,
                &e.clearance,
                &e.detail,
            );
            if !ct_eq(&e.entry_hash, &recomputed) {
                return (false, idx, hex_encode(&self.head_hash));
            }
            expected_prev = e.entry_hash;
            expected_seq += 1;
        }
        if !ct_eq(&expected_prev, &self.head_hash) {
            return (false, self.entries.len(), hex_encode(&self.head_hash));
        }
        (true, self.total_entries as usize, hex_encode(&self.head_hash))
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let n = self.entries.len();
        let skip = n.saturating_sub(limit);
        self.entries.iter().skip(skip).cloned().collect()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn tamper_for_test(&mut self, idx: usize) {
        if let Some(e) = self.entries.get_mut(idx) {
            e.detail.push_str(" [TAMPERED]");
        }
    }
}

pub fn verify_bearer_auth(expected_token: Option<&str>, auth_header: Option<&str>) -> bool {
    match expected_token {
        None => true,
        Some(expected) => match auth_header {
            Some(hdr) => {
                if let Some(token) = hdr.strip_prefix("Bearer ") {
                    ct_eq(token.trim().as_bytes(), expected.as_bytes())
                } else {
                    false
                }
            }
            None => false,
        },
    }
}
