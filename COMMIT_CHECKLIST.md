Commit Safety & Checklist
=========================

Before committing or opening a PR for the scaffold phase, verify the
following to avoid leaking secrets or committing transient build artifacts.

Local checks
------------

- Run formatting and linting:

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
```

- Run tests:

```bash
cargo test --workspace
```

- Ensure no secret files are staged. Common sensitive file patterns are:

  - `*.env`, `*.key`, `*.pem`, `*.p12`, `*.sqlite`.

  Use `git status --porcelain` to inspect staged files.

- If you use environment secrets for local testing, ensure they are listed in
  `.gitignore` and not committed.

Repository hygiene
------------------

- Keep the `Cargo.lock` file uncommitted for libraries; for applications you
  may commit it. This repository currently ignores `Cargo.lock` for the root.
- Do not commit large binary blobs or platform-specific builds (`/target`,
  `/dist`, `/build`). They are already listed in `.gitignore`.

If you want, I can add a pre-commit hook template that runs these checks
automatically before allowing a commit.
