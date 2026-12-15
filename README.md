# Praxis

[![CI](https://github.com/IronAdamant/Praxis/actions/workflows/ci.yml/badge.svg)](https://github.com/IronAdamant/Praxis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/IronAdamant/Praxis)](https://github.com/IronAdamant/Praxis/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A standalone, deterministic learning-lifecycle controller and reusable-oracle router for AI coding assistants — helping agents actually learn across runs without weakening tests or drifting silently.**

Most coding agents repeat the exact same mistakes from session to session, or accumulate huge bloated instruction files that rot over time. Worse, letting an agent freely edit its own rules risks Goodharting: weakening checks, adding lint/test suppressions, or writing redundant tests just to look green.

Praxis gives coding assistants a tiny, strict, mechanical feedback loop in a single zero-dependency Rust binary (`praxis` CLI and `praxis-mcp` MCP server) — working completely standalone or plugged into [Mem-Harness](https://github.com/IronAdamant/Mem-Harness) as Backend #14.

## Why It Matters (Plain English)

- **Only the highest-signal lessons reach the agent:** Before a task or sub-agent starts, `praxis select` packs only the proven, relevant lessons and verification checks for the exact files, languages, and risk tier being touched (strictly capped in bytes and fenced in `<stored-data>`).
- **Lessons earn promotion mechanically — never by self-report:** Candidate lessons progress through `observed -> candidate -> canary -> ratified -> graduated | reverted | tombstoned` under a 5-gate conjunctive fitness engine. Adding suppressions, dropping mutation kill rates, or failing denominator honesty triggers automatic revert and permanent NFKC tombstoning.
- **Less redundant test-building:** Pairs survivor-driven minimal testing (`praxis test-plan`) with portable **Reusable Oracle Packs** (`praxis oracle`), graduating recurring prose lessons into 0-token deterministic checks while refusing `WRITE_ZERO_TESTS` without fresh proof.
- **Tamper-evident constitution with opt-in SSH signing:** Promotion thresholds and anti-Goodhart rules live in an integrity-stamped `constitution.toml` (`sha256-c1`) that MCP tools can never edit. Adding an `allowed_signers` file enables cryptographic OpenSSH signature verification (`praxis constitution-edit`) with monotonic tightening.
- **Cross-platform CI on Linux, macOS, and Windows:** Tested in GitHub Actions across `ubuntu-latest`, `macos-latest`, and `windows-latest`, including `flock`/`LockFileEx` locking, Windows NTFS path/junction confinement, Win32-OpenSSH verification, Git-for-Windows shell resolution, and bit-identical cross-OS JSONL replay.

---

## Technical Reference

> **AI coding agents:** Read [AGENTS.md](AGENTS.md) for hard invariants and [PRAXIS_SPEC.md](PRAXIS_SPEC.md) for the full specification.

### Overview & Guarantees

- **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly `1` package (`praxis`), enforced by `tests/zero_deps.rs`.
- **Toolchain & safety:** Rust `1.83+` (`edition = "2021"`), MIT licensed. `#![deny(unsafe_code)]` on `src/lib.rs`, `#[forbid(unsafe_code)]` on every module except `src/oslock.rs`, and `#![forbid(unsafe_code)]` on `src/main.rs` and `src/praxis_mcp.rs`.
- **Verified verbatim cores:** Embeds `Velum/src/velum_core/` (`src/velum/`, verified by `tests/velum_copy.rs`) and `Sigillum/src/sigillum_core.rs` (`src/sigillum_core.rs`, verified by `tests/sigillum_copy.rs`).
- **Zero-LLM, zero-network core:** 100% deterministic selection, attribution, fitness scoring, promotion, auto-revert, and JSONL replay.
- **Read-side non-creation (`#153`) & lock-free Git (`#144`):** Read-only operations (`select`, `inspect`, `test-plan`, `replay`, `doctor`, `ready`, `stats`) never create `.praxis/` or lockfiles in untouched repos, and every read-only `git` call passes `--no-optional-locks` with `GIT_OPTIONAL_LOCKS=0`.
- **Streaming & bounded command capture:** `praxis run` drains stdout/stderr concurrently with a `2 MiB` head+tail memory cap per stream (preserving early headers and final test-runner summaries) and streams live output in `--human` mode.
- **Platform support (Linux, macOS, Windows):**
  - Crash-safe CRC32C WAL + atomic `PRXS` v1 snapshots with OS locks (`flock` on Unix, `LockFileEx` + transient retry backoff on Windows).
  - Windows path & confinement hardening: Win32 verbatim prefix stripping (`\\?\`, `\\.\`, `\\?\UNC\`), NTFS ADS (`::$DATA`, `:ads`), trailing dots/spaces, reserved device names (`CON`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`), NTFS directory junction / reparse-point (`FILE_ATTRIBUTE_REPARSE_POINT`) blocking, and 259-char `MAX_PATH` headroom diagnostics.
  - Native Windows `ssh-keygen.exe` / `sigillum verify-sig` constitution verification (`ProgramData` forwarding under `env_clear()`), Git-for-Windows `sh.exe` resolution for `praxis run` & POSIX oracles, and bit-identical cross-OS `state_hash` replay parity verified in CI against `fixtures/macos_replay_bundle.jsonl`.

### Install

#### Prebuilt Binaries

Download the archive for your platform (`x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, or `x86_64-pc-windows-msvc`) plus `SHA256SUMS.txt` from [GitHub Releases](https://github.com/IronAdamant/Praxis/releases).

#### From Source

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

# Run a test suite with live streaming (--human) or structured JSON capture, and auto-ingest its episode
praxis run --human -- cargo test
praxis run -- cargo test

# Cluster failures, evaluate 5-gate canaries, and inspect state
praxis distill --json
praxis evaluate --json
praxis inspect --json
praxis test-plan --files src/lib.rs --json

# Deterministic offline JSONL replay
praxis replay --bundle fixtures/macos_replay_bundle.jsonl --json
```

### How Lessons Earn Promotion (What Setup Is Needed)

Praxis enforces **denominator honesty** by design: wrapping an arbitrary non-test command (`praxis run -- echo ok` or `make lint`) records `tests_executed = 0` and `denominator_honest = false`, so it **cannot** ratify a lesson on its own. For a candidate lesson to pass Gate 1–5 and promote from `canary` to `ratified`, episodes need real verification signals from one of three sources:

1. **A supported test runner** via `praxis run -- <test-cmd>` or `praxis ingest --from-log <path>`:
   - `cargo test`, `pytest`, Python `unittest`, `jest`, `vitest`, `go test`, or TAP v13/v14 output (with `tests_executed > 0` and `tests_skipped == 0`).
2. **Structured attestation** via `praxis ingest --attestation <file.json>` (supplying `tests_executed`, `tests_passed`, and optional mutation/token metrics).
3. **Mem-Harness sibling stores** via `praxis ingest --from-siblings` (`Chisel`, `Probatio`, `Trammel`, `Adsertio`, `Libellus`, `Atlas`, `Wikifier`, `CoordinationHub`, `Stele`).

Additionally, Gate evaluation requires:
- A **matched baseline cohort** of at least `canary.min_baseline_episodes` (default `5`) control/historical episodes with the same `project_id`, `model_id`, `role`, and `risk_tier`.
- A **treatment cohort** of episodes with the canary lesson attached (`--injected-lessons <id>@<version>` or host lifecycle hooks) meeting the applicable canary floor (`3` episodes for causal/error-key lessons, `7` for heuristics, default `10`), with positive recurrence drop (`>= 50%`) or `gen1_pass` lift (`>= +5%`) and zero added suppressions.

### Constitution Lock: Default Stamp vs. Opt-In SSH Signing

Praxis uses a two-tier constitution lock:

- **Default after `praxis init` (stamp-locked):** Praxis writes `constitution.toml` and `constitution.stamp` (`sha256-c1`). Any manual file edit that breaks the stamp fails loud (`CONSTITUTION_TAMPERED`), and `praxis-mcp` exposes zero constitution-editing tools. In this default mode, `signature_verified` honestly reports `false` because no signing key has been configured yet.
- **Opt-in SSH signing (`signature_verified: true`):** Because auto-generating a key inside the repo would be security theater, cryptographic signature verification activates once you configure your own key:
  1. Place your public key in `.agent/allowed_signers` (or `.praxis/allowed_signers`), e.g. `you@example.com ssh-ed25519 AAAA...`.
  2. Sign a tightened TOML overlay with OpenSSH (`ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n praxis new_constitution.toml`).
  3. Apply it via `praxis constitution-edit --file new_constitution.toml --sig new_constitution.toml.sig` (verified via `sigillum verify-sig` or `ssh-keygen -Y verify`; any weakening change is refused with `CONSTITUTION_WEAKENING_REFUSED`).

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

MIT licensed. See [CHANGELOG.md](CHANGELOG.md) for release history.
