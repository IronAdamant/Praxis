# Praxis

**A standalone, deterministic learning-lifecycle controller and reusable-oracle router for AI coding assistants — helping agents actually learn across runs without weakening tests or drifting silently.**

Most coding agents repeat the exact same mistakes from session to session, or accumulate huge bloated instruction files that rot over time. Worse, letting an agent freely edit its own rules risks Goodharting: weakening checks, adding lint/test suppressions, or writing redundant tests just to look green.

Praxis gives coding assistants a tiny, strict, mechanical feedback loop in a single zero-dependency Rust binary (`praxis` CLI and `praxis-mcp` MCP server) — working completely standalone or plugged into [Mem-Harness](https://github.com/IronAdamant/Mem-Harness) as Backend #14.

## Why It Matters (Plain English)

- **Only the highest-signal lessons reach the agent:** Before a task or sub-agent starts, `praxis select` packs only the proven, relevant lessons and verification checks for the exact files, languages, and risk tier being touched (strictly capped in bytes and fenced in `<stored-data>`).
- **Lessons earn promotion mechanically — never by self-report:** Candidate lessons progress through `observed -> candidate -> canary -> ratified -> graduated | reverted | tombstoned` under a 5-gate conjunctive fitness engine. Adding suppressions, dropping mutation kill rates, or failing denominator honesty triggers automatic revert and permanent NFKC tombstoning.
- **Less redundant test-building:** Pairs survivor-driven minimal testing (`praxis test-plan`) with portable **Reusable Oracle Packs** (`praxis oracle`), graduating recurring prose lessons into 0-token deterministic checks while refusing `WRITE_ZERO_TESTS` without fresh proof.
- **Immutable constitution lock:** Promotion thresholds and anti-Goodhart rules live in an integrity-stamped `constitution.toml` that MCP tools can never edit — only signed CLI edits (`praxis constitution-edit`) with monotonic tightening are permitted.
- **Works natively on macOS, Linux, and Windows:** Full cross-OS parity verified on **Windows**, macOS, and Linux — including native `LockFileEx` file locking, NTFS Alternate Data Stream / reparse-point / directory-junction confinement, 259-char `MAX_PATH` headroom checks, Win32-OpenSSH signed constitution verification, Git-for-Windows POSIX shell resolution (rejecting WSL `System32\bash.exe` stubs), and bit-identical LF/CRLF offline replay.

---

## Technical Reference

> **AI coding agents:** Read [AGENTS.md](AGENTS.md) for hard invariants and [PRAXIS_SPEC.md](PRAXIS_SPEC.md) for the full specification.

### Overview & Guarantees

- **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly `1` package (`praxis`), enforced by `tests/zero_deps.rs`.
- **Toolchain & safety:** Rust `1.83+` (`edition = "2021"`), MIT licensed. `#![deny(unsafe_code)]` on `src/lib.rs`, `#[forbid(unsafe_code)]` on every module except `src/oslock.rs`, and `#![forbid(unsafe_code)]` on `src/main.rs` and `src/praxis_mcp.rs`.
- **Verified verbatim cores:** Embeds `Velum/src/velum_core/` (`src/velum/`, verified by `tests/velum_copy.rs`) and `Sigillum/src/sigillum_core.rs` (`src/sigillum_core.rs`, verified by `tests/sigillum_copy.rs`).
- **Zero-LLM, zero-network core:** 100% deterministic selection, attribution, fitness scoring, promotion, auto-revert, and JSONL replay.
- **Read-side non-creation (`#153`) & lock-free Git (`#144`):** Read-only operations (`select`, `inspect`, `test-plan`, `replay`, `doctor`, `ready`, `stats`) never create `.praxis/` or lockfiles in untouched repos, and every read-only `git` call passes `--no-optional-locks` with `GIT_OPTIONAL_LOCKS=0`.
- **Platform support (macOS, Linux, Windows):**
  - Crash-safe CRC32C WAL + atomic `PRXS` v1 snapshots with OS locks (`flock` on Unix, `LockFileEx` + transient retry backoff on Windows).
  - Full Windows path & confinement hardening: Win32 verbatim prefix stripping (`\\?\`, `\\.\`, `\\?\UNC\`), NTFS ADS (`::$DATA`, `:ads`), trailing dots/spaces, reserved device names (`CON`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`), NTFS directory junction / reparse-point (`FILE_ATTRIBUTE_REPARSE_POINT`) blocking, and 259-char `MAX_PATH` headroom diagnostics.
  - Native Windows `ssh-keygen.exe` / `sigillum verify-sig` constitution verification (`ProgramData` forwarding under `env_clear()`), Git-for-Windows `sh.exe` resolution for `praxis run` & POSIX oracles, and verified bit-identical cross-OS `state_hash` replay parity against the macOS multi-language corpus (`fixtures/macos_replay_bundle.jsonl`).

### Install (From Source)

```sh
git clone https://github.com/IronAdamant/Praxis && cd Praxis
cargo install --path . --locked   # installs `praxis` and `praxis-mcp` to ~/.cargo/bin
praxis doctor --json
```

### Quickstart

```sh
# Read-only readiness and diagnostics (zero files created)
praxis ready --json
praxis doctor --json

# Initialize project store (.praxis/, auto-excluded in .git/info/exclude; override with PRAXIS_DIR)
praxis init

# Select budgeted lessons, active oracles, and minimal test policy
praxis select --files src/lib.rs --role builder --risk-tier R1 --json

# Run a command and auto-ingest its episode outcome
praxis run -- cargo test

# Cluster failures, evaluate 5-gate canaries, and inspect state
praxis distill --json
praxis evaluate --json
praxis inspect --json
praxis test-plan --files src/lib.rs --json

# Deterministic offline JSONL replay
praxis replay --bundle fixtures/macos_replay_bundle.jsonl --json
```

### MCP Server (`praxis-mcp`) & Mem-Harness Integration

`praxis-mcp` serves 8 tools across 3 groups (`PRAXIS_TOOLS` / `PRAXIS_DISABLE` / `AGENTS.md` live reload):

- **`core`:** `praxis_select`, `praxis_ingest`, `praxis_test_plan`, `praxis_inspect`, `praxis_oracle`
- **`lifecycle`:** `praxis_distill`, `praxis_evaluate`
- **`admin`:** `praxis_replay`

When fronted by **Mem-Harness** (`MEM_HARNESS=1`), Praxis operates natively as Backend #14 with externalized `PRAXIS_DIR` storage, lifecycle episode hooks (`brief.praxis_mode`: `off | shadow | canary | autonomous`), read-only sibling adapter ingestion, and curated shortlist routing (`praxis_select`, `praxis_test_plan`). For standalone hook wiring without Mem-Harness, run `praxis hook --host <claude|agy|grok|generic>`.

### Build, Lint & Test

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

MIT licensed.
