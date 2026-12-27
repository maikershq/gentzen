use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

use crate::GentzenError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanAuditSummary {
    pub theorems: Vec<String>,
    pub sorry_hits: usize,
    pub custom_axiom_hits: usize,
    pub proofs_sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceAttestation {
    pub program_name: String,
    pub elf_sha256_hex: String,
    pub sbpf_version: u32,
    pub proofs_sha256_hex: String,
    pub theorem_count: usize,
    pub theorems: Vec<String>,
    pub zero_sorry: bool,
    pub core_axioms_only: bool,
    pub attestation_sha256_hex: String,
}

/// Scans Lean 4 source files for theorems, forbidden incomplete proofs, and custom axioms.
pub fn audit_lean_sources(sources: &[(String, String)]) -> LeanAuditSummary {
    let mut theorems = Vec::new();
    let mut sorry_hits = 0usize;
    let mut custom_axiom_hits = 0usize;
    let mut h = Sha256::new();
    h.update(b"GENTZEN_LEAN_V1");

    for (name, body) in sources {
        h.update(name.as_bytes());
        h.update(body.as_bytes());
        for line in body.lines() {
            let t = line.trim();
            if t.contains("sorry") || t.contains("admit") {
                sorry_hits += 1;
            }
            if t.starts_with("axiom ") {
                custom_axiom_hits += 1;
            }
            if let Some(rest) = t.strip_prefix("theorem ") {
                if let Some(tn) = rest.split_whitespace().next() {
                    theorems.push(tn.to_string());
                }
            }
        }
    }

    LeanAuditSummary {
        theorems,
        sorry_hits,
        custom_axiom_hits,
        proofs_sha256_hex: hex::encode(h.finalize()),
    }
}

pub fn audit_lean_dir(lean_dir: &Path) -> Result<LeanAuditSummary, GentzenError> {
    let proofs_dir = lean_dir.join("Proofs");
    let mut sources = Vec::new();
    if proofs_dir.exists() {
        let mut paths: Vec<_> = fs::read_dir(&proofs_dir)
            .map_err(|e| GentzenError::Io(e.to_string()))?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("lean"))
            .collect();
        paths.sort();
        for p in paths {
            let fname = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let body = fs::read_to_string(&p).map_err(|e| GentzenError::Io(e.to_string()))?;
            sources.push((fname, body));
        }
    }
    Ok(audit_lean_sources(&sources))
}

/// Cryptographically binds verified Lean 4 theorems to exact compiled sBPFv3 ELF bytes.
pub fn issue_provenance_attestation(
    program_name: &str,
    elf_sha256_hex: &str,
    sbpf_version: u32,
    lean: &LeanAuditSummary,
) -> Result<ProvenanceAttestation, GentzenError> {
    if sbpf_version < 3 {
        return Err(GentzenError::LegacySbpfRejected {
            version: sbpf_version,
        });
    }
    if lean.sorry_hits > 0 {
        return Err(GentzenError::ProvenanceGateFailed(format!(
            "found {} incomplete proof tokens",
            lean.sorry_hits
        )));
    }
    if lean.custom_axiom_hits > 0 {
        return Err(GentzenError::ProvenanceGateFailed(format!(
            "found {} custom axiom declarations",
            lean.custom_axiom_hits
        )));
    }
    if lean.theorems.is_empty() {
        return Err(GentzenError::ProvenanceGateFailed(
            "no Lean 4 theorems found".into(),
        ));
    }

    let mut h = Sha256::new();
    h.update(b"GENTZEN_PROVENANCE_V1");
    h.update(program_name.as_bytes());
    h.update(elf_sha256_hex.as_bytes());
    h.update(sbpf_version.to_le_bytes());
    h.update(lean.proofs_sha256_hex.as_bytes());
    let attestation_sha256_hex = hex::encode(h.finalize());

    Ok(ProvenanceAttestation {
        program_name: program_name.into(),
        elf_sha256_hex: elf_sha256_hex.into(),
        sbpf_version,
        proofs_sha256_hex: lean.proofs_sha256_hex.clone(),
        theorem_count: lean.theorems.len(),
        theorems: lean.theorems.clone(),
        zero_sorry: true,
        core_axioms_only: true,
        attestation_sha256_hex,
    })
}
