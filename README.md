# gentzen

[![CI](https://github.com/maikershq/gentzen/actions/workflows/ci.yml/badge.svg)](https://github.com/maikershq/gentzen/actions/workflows/ci.yml)
[![Lean 4](https://img.shields.io/badge/Lean%204-6%20Theorems%20%7C%200%20sorry-2563EB)](./lean/Proofs/Gentzen.lean)
[![License](https://img.shields.io/badge/License-All%20Rights%20Reserved-334155)](./LICENSE)

sBPFv3 Epoch 1111 binary verifier, line-attributed CU flamegraph & PR regression gate, Pinocchio/Native Codama IDL + `STAV` safety analyzer (`arXiv:2612.12784v1`), and Lean 4 -> deployed-ELF SHA-256 provenance CI gate.

## Architecture

![Gentzen Architecture](./docs/specs/diagrams/01a2b8f7c86a7a37/gentzen-architecture.svg)

Generated sBPFv3 CU Flamegraph (live institutional program suite):

![Gentzen CU Flamegraph](./docs/proofs/01a2b8f7c86a7a37-cu-flamegraph.svg)

Full specification: [docs/specs/01a2b8f7c86a7a37-gentzen-spec.md](./docs/specs/01a2b8f7c86a7a37-gentzen-spec.md)

## Quickstart & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
(cd lean && lake build)
cargo run -p gentzen-cli -- demo-verify --audit-siblings \
  --out docs/proofs/01a2b8f7c86a7a37-verification-proof.json \
  --svg docs/proofs/01a2b8f7c86a7a37-cu-flamegraph.svg
```
