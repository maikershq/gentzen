# Gentzen Repository Rules

This repository (`maikershq/gentzen`) is a **PRIVATE** All Rights Reserved repository.

## Mandatory Verification Commands

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `(cd lean && ! grep -rn "sorry" Proofs Proofs.lean && lake build)`
- `cargo run -p gentzen-cli -- demo-verify`

## Hygiene & Boundaries

- Keep every non-Markdown source file strictly `< 420 LOC`.
- Never allow incomplete proofs or custom axioms to pass provenance sealing.
- Every commit must be GPG-signed as `Soona <code@chainsona.dev>` (`460A47CDE08D2F63`).
