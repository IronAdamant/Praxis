# Praxis Agent Contract

Praxis (`praxis`, `praxis-mcp`) is a standalone, zero-dependency, pure-`std` Rust lesson-lifecycle engine and repository-check router. See `PRAXIS_SPEC.md` for full design details.

## Hard Invariants

1. **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` stay empty; `Cargo.lock` contains strictly 1 package (`praxis`).
2. **Rust toolchain:** Rust `1.83.0` (`edition = "2021"`).
3. **Memory safety:** `#![deny(unsafe_code)]` on `src/lib.rs`, `#[forbid(unsafe_code)]` on every module except `src/oslock.rs`, and `#![forbid(unsafe_code)]` on `src/main.rs` and `src/praxis_mcp.rs`.
4. **Verbatim embedded core (never edit):**
   - `src/velum/` (38 files verbatim from `Velum v0.3.6` `src/velum_core/`, including `compact.rs`, `git_config.rs`, `git_union.rs`, `health.rs`, `os_tools_resolve.rs`, `root.rs`, and `stamp.rs`)
5. **Zero-LLM, zero-network core:** All selection, attribution, fitness, promotion, auto-revert, and replay decisions are 100% deterministic.
6. **Read-side non-creation (#153):** Read-only operations (`select`, `inspect`, `test-plan`, `replay`, `doctor`, `ready`, `stats`) must never create `.praxis/`, lockfiles, or directories in untouched repositories.
7. **Lock-free Git hygiene (#144):** Every read-only `git` invocation passes `--no-optional-locks` and sets `GIT_OPTIONAL_LOCKS=0`.
8. **Fail-loud & forward-compatible:** Never silently reset corrupt WAL frames, tampered constitutions, invalid UTF-8, or symlink escapes. Preserve unknown JSON keys verbatim in `extra` maps with a stderr lint warning.
9. **Modularity ceiling:** Keep every non-verbatim Rust source module single-purpose and `<= 500` code lines (excluding blank lines and comments).
10. **Zero-overlap boundary:** Praxis is strictly read-only toward all sibling tool stores and never mutates foreign repositories or stores.

## Acceptance Gates

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## MCP Tool Groups (`praxis-mcp`)

- `core`: `praxis_select`, `praxis_ingest`, `praxis_test_plan`, `praxis_inspect`, `praxis_oracle`, `praxis_candidates_import`, `praxis_reject`
- `lifecycle`: `praxis_distill`, `praxis_evaluate`
- `admin`: `praxis_replay`
