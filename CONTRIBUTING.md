# Contributing to Gentzen

1. Keep every non-Markdown source file strictly under `420 LOC`.
2. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `(cd lean && lake build)`.
3. Stage explicit paths only and use GPG-signed single-line conventional commits.
