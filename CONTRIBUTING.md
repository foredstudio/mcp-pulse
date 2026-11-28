# Contributing to mcp-pulse

Thank you for considering contributing to `mcp-pulse`!

## Development Setup

Ensure you have Rust 1.75 or later installed (`rustup update stable`).

```bash
git clone https://github.com/foredstudio/mcp-pulse.git
cd mcp-pulse
cargo test --all-targets
```

## Code Quality Checks

Every pull request must pass all CI checks cleanly without warnings:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

## Guidelines

- Keep dependencies minimal and well-audited.
- Never include real secrets or credentials in tests; construct synthetic test tokens dynamically or use clearly fake fixtures.
- Add unit tests for new policy rules, secret detectors, or metrics logic, and integration tests in `tests/` for proxy behavior changes.
- Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`).

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Implement your change with tests and documentation updates.
3. Run the local quality checks listed above.
4. Open a Pull Request describing the motivation, behavior change, and verification steps.
