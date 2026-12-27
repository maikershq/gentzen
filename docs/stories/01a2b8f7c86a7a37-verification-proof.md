---
date: 2026-12-27
type: success
status: validated
related_specs:
  - ../specs/01a2b8f7c86a7a37-gentzen-spec.md
evidence_links:
  - ../proofs/01a2b8f7c86a7a37-verification-proof.json
  - ../proofs/01a2b8f7c86a7a37-cu-flamegraph.svg
  - ../../lean/Proofs/Gentzen.lean
---

# Gentzen Live Multi-Program sBPFv3 Audit & Provenance Proof

## Claim & Evidence

- **Lean 4 formal verification (`leanprover/lean4:v4.37.1`):** `6/6` theorems kernel-checked with `0 sorry`, `0` warnings, standard Lean core axioms only (`lean/Proofs/Gentzen.lean`).
- **Property-based fuzzing (`proptest`):** `10,000` randomized baseline/candidate/tolerance tuples verify CU regression gate soundness.
- **Live audit across 4 real compiled sBPFv3 Solana programs (`kaldor`, `bessel`, `coase`, `lundberg`):**
  - All 4 ELFs verified `e_machine = 0x00F7`, `sbpf_version = 3`, `epoch_1111_compliant = true`, with exact SHA-256 digests bound to all `23` Lean 4 theorems (`0 sorry`, core axioms only) -> [01a2b8f7c86a7a37-verification-proof.json](../proofs/01a2b8f7c86a7a37-verification-proof.json).
  - Rendered real line-attributed CU flamegraph SVG -> [01a2b8f7c86a7a37-cu-flamegraph.svg](../proofs/01a2b8f7c86a7a37-cu-flamegraph.svg).
  - Confirmed traps: legacy `sBPFv2` rejected, injected missing-signer Pinocchio handler flagged `CRITICAL` by `STAV`, and `+15%` CU regression blocked by PR gate.
