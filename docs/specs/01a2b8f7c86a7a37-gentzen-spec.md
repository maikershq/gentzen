---
date: 2026-12-27
status: verified
uuid16: 01a2b8f7c86a7a37
---

# Gentzen sBPFv3 DevSecOps & Provenance Specification

## Problem & Goal

Solana Epoch 1111 mandated `sBPFv3` binaries while high-throughput protocol teams migrated off Anchor into bare-metal `Pinocchio`, `Quasar`, `Rattle`, and native Rust. This migration left three acute CI gaps: zero line-level CU flamegraph/regression gates, zero automated Pinocchio-to-Codama IDL & `STAV` access-control safety matrices (`arXiv:2612.12784v1`), and zero cryptographic provenance binding deployed `.so` ELF bytes to Lean 4 proofs (`0 sorry`, core axioms only).

**Gentzen** delivers all four checks in one CI-native Rust CLI and library.

### Diagram: Gentzen Architecture

![Gentzen Architecture](./diagrams/01a2b8f7c86a7a37/gentzen-architecture.svg)

This diagram depicts how Gentzen ingests a Solana Pinocchio/Native workspace, verifies Epoch 1111 `sBPFv3` compliance, extracts a Codama-1.0 IDL + `STAV` safety findings, renders a CU flamegraph SVG with PR regression gating, and seals a cryptographic `ProvenanceAttestation`. Read it before integrating Gentzen into a Solana program CI workflow.

- Main entities: `elf.rs` parses raw ELF64 headers (`e_machine`, `e_flags >= 3`); `idl_stav.rs` extracts handlers, account discriminators, and missing signer/owner checks; `flamegraph.rs` emits white-background SVG flamegraphs and PR bps gates; `provenance.rs` seals ELF SHA-256 + Lean 4 theorem hashes.
- Flow: 1. Inspect `.so` binary and reject legacy `< v3`. 2. Scan Rust source for Codama IDL and `STAV` critical findings. 3. Compare CU profile against baseline bps tolerance and render SVG. 4. Audit `lean/Proofs/*.lean` and issue `attestation_sha256_hex`.
- Failure/edge paths: Legacy ELF -> `LegacySbpfRejected`; CU bloat -> `CuRegressionExceeded`; incomplete proof or custom axiom -> `ProvenanceGateFailed`.
- References: [elf.rs](../../crates/gentzen-core/src/elf.rs), [flamegraph.rs](../../crates/gentzen-core/src/flamegraph.rs), [idl_stav.rs](../../crates/gentzen-core/src/idl_stav.rs), [provenance.rs](../../crates/gentzen-core/src/provenance.rs), [Gentzen.lean](../../lean/Proofs/Gentzen.lean).

## Formal Invariants (`lean/Proofs/Gentzen.lean`)

1. `sbpf_v3_gate_rejects_legacy`
2. `cu_regression_gate_sound`
3. `flamegraph_frame_sum_bounded`
4. `stav_missing_signer_flagged`
5. `provenance_rejects_incomplete_or_axiom`
6. `elf_digest_change_invalidates_attestation`
