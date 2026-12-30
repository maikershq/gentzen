# Gentzen Repository Rules

This repository (`maikershq/gentzen`) is a **PUBLIC** All Rights Reserved (Source-Available) repository.

## Mandatory Verification Commands

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `(cd lean && ! grep -rn "sorry" Proofs Proofs.lean && lake build)`
- `cargo run -p gentzen-cli -- demo-verify`

## Public Repository Hygiene & Boundaries

- Start at `docs/index.md` for architecture, proofs, and specs.
- Keep every non-Markdown source file strictly `< 420 LOC`.
- Never allow incomplete proofs or custom axioms to pass provenance sealing.
- Never commit secrets, `.env` files, non-RFC5737 server IPs, private key or host configs, local developer or host absolute paths, internal strategy docs, or binary bloat (`.mp4`, `.mov`, `.apk`, `.zip`, `.so`).
- Every commit must be GPG-signed as `Soona <code@chainsona.dev>` (`460A47CDE08D2F63`).
