use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::GentzenError;

pub const EM_BPF: u16 = 0x00F7;
pub const EM_SBPF: u16 = 0x0107;
pub const MIN_SBPF_VERSION_EPOCH_1111: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSectionSummary {
    pub index: u16,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub size_bytes: u64,
    pub estimated_instructions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbpfElfReport {
    pub size_bytes: usize,
    pub sha256_hex: String,
    pub e_machine: u16,
    pub sbpf_version: u32,
    pub epoch_1111_compliant: bool,
    pub section_count: u16,
    pub program_header_count: u16,
    pub executable_bytes: u64,
    pub estimated_instructions: u64,
    pub sections: Vec<ElfSectionSummary>,
}

fn read_u16(b: &[u8], o: usize) -> Result<u16, GentzenError> {
    let s: [u8; 2] = b
        .get(o..o + 2)
        .ok_or(GentzenError::InvalidElf("truncated u16"))?
        .try_into()
        .map_err(|_| GentzenError::InvalidElf("u16 slice"))?;
    Ok(u16::from_le_bytes(s))
}

fn read_u32(b: &[u8], o: usize) -> Result<u32, GentzenError> {
    let s: [u8; 4] = b
        .get(o..o + 4)
        .ok_or(GentzenError::InvalidElf("truncated u32"))?
        .try_into()
        .map_err(|_| GentzenError::InvalidElf("u32 slice"))?;
    Ok(u32::from_le_bytes(s))
}

fn read_u64(b: &[u8], o: usize) -> Result<u64, GentzenError> {
    let s: [u8; 8] = b
        .get(o..o + 8)
        .ok_or(GentzenError::InvalidElf("truncated u64"))?
        .try_into()
        .map_err(|_| GentzenError::InvalidElf("u64 slice"))?;
    Ok(u64::from_le_bytes(s))
}

/// Parses an ELF64 Solana BPF/sBPF binary and verifies Epoch 1111 sBPFv3 compliance.
pub fn inspect_sbpf_elf(bytes: &[u8]) -> Result<SbpfElfReport, GentzenError> {
    if bytes.len() < 64 {
        return Err(GentzenError::InvalidElf("header shorter than 64 bytes"));
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err(GentzenError::InvalidElf("missing ELF magic"));
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err(GentzenError::InvalidElf("expected ELF64 little-endian"));
    }
    let e_machine = read_u16(bytes, 18)?;
    if e_machine != EM_BPF && e_machine != EM_SBPF {
        return Err(GentzenError::InvalidElf("not a BPF/sBPF ELF machine type"));
    }
    let e_shoff = read_u64(bytes, 40)? as usize;
    let e_flags = read_u32(bytes, 48)?;
    let e_phnum = read_u16(bytes, 56)?;
    let e_shentsize = read_u16(bytes, 58)? as usize;
    let e_shnum = read_u16(bytes, 60)?;

    let mut sections = Vec::new();
    let mut exec_bytes = 0u64;
    if e_shoff > 0 && e_shentsize >= 64 {
        for i in 0..e_shnum {
            let off = e_shoff.saturating_add((i as usize).saturating_mul(e_shentsize));
            if off.saturating_add(64) > bytes.len() {
                break;
            }
            let sh_type = read_u32(bytes, off + 4)?;
            let sh_flags = read_u64(bytes, off + 8)?;
            let sh_size = read_u64(bytes, off + 32)?;
            // SHF_EXECINSTR = 0x4
            let is_exec = (sh_flags & 0x4) != 0;
            if is_exec {
                exec_bytes = exec_bytes.saturating_add(sh_size);
            }
            sections.push(ElfSectionSummary {
                index: i,
                sh_type,
                sh_flags,
                size_bytes: sh_size,
                estimated_instructions: if is_exec { sh_size / 8 } else { 0 },
            });
        }
    }

    let mut h = Sha256::new();
    h.update(bytes);
    let sha256_hex = hex::encode(h.finalize());
    let epoch_1111_compliant = e_flags >= MIN_SBPF_VERSION_EPOCH_1111;

    Ok(SbpfElfReport {
        size_bytes: bytes.len(),
        sha256_hex,
        e_machine,
        sbpf_version: e_flags,
        epoch_1111_compliant,
        section_count: e_shnum,
        program_header_count: e_phnum,
        executable_bytes: exec_bytes,
        estimated_instructions: exec_bytes / 8,
        sections,
    })
}

pub fn enforce_sbpf_v3(report: &SbpfElfReport) -> Result<(), GentzenError> {
    if !report.epoch_1111_compliant {
        return Err(GentzenError::LegacySbpfRejected {
            version: report.sbpf_version,
        });
    }
    Ok(())
}

/// Builds a minimal valid synthetic ELF64 header for deterministic unit/CI testing.
pub fn build_synthetic_sbpf_elf(sbpf_version: u32, exec_size: u64) -> Vec<u8> {
    let mut b = vec![0u8; 192];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // 64-bit
    b[5] = 1; // little-endian
    b[6] = 1; // version
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
    b[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff = 64
    b[48..52].copy_from_slice(&sbpf_version.to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    b[60..62].copy_from_slice(&2u16.to_le_bytes()); // 2 section headers
                                                    // Section 1 at offset 128: SHT_PROGBITS (1), SHF_ALLOC | SHF_EXECINSTR (0x6)
    b[128 + 4..128 + 8].copy_from_slice(&1u32.to_le_bytes());
    b[128 + 8..128 + 16].copy_from_slice(&0x6u64.to_le_bytes());
    b[128 + 32..128 + 40].copy_from_slice(&exec_size.to_le_bytes());
    b
}
