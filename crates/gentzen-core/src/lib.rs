pub mod elf;
pub mod flamegraph;
pub mod idl_stav;
pub mod provenance;

#[cfg(test)]
mod tests;

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GentzenError {
    #[error("invalid ELF binary: {0}")]
    InvalidElf(&'static str),
    #[error("legacy sBPF version {version} rejected (Epoch 1111 mandates sBPFv3)")]
    LegacySbpfRejected { version: u32 },
    #[error("CU regression exceeded threshold: baseline={baseline} candidate={candidate} (+{delta_bps} bps > {max_bps} bps)")]
    CuRegressionExceeded {
        baseline: u64,
        candidate: u64,
        delta_bps: u64,
        max_bps: u64,
    },
    #[error("provenance gate failed: {0}")]
    ProvenanceGateFailed(String),
    #[error("I/O error: {0}")]
    Io(String),
}
