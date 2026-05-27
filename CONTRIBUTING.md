# Coding standards and contribution guide

Follow these conventions for code quality and maintainability:

- Use crate-level and public-item doc comments (`//!` and `///`).
- Keep functions short and focused (Single Responsibility Principle).
- Prefer explicit types and avoid `unwrap()` in library code; use `anyhow`/`Result`.
- Write unit tests for all public behaviors and edge cases.
- Aim for readable multiline formatting — align struct fields and long expressions.
- Run `cargo fmt` and `cargo clippy` before opening PRs.
- Do not include secrets or PII in the repo.

Formatting tools:

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
```
