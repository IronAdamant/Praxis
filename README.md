# Praxis

[![CI](https://github.com/IronAdamant/Praxis/actions/workflows/ci.yml/badge.svg)](https://github.com/IronAdamant/Praxis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/IronAdamant/Praxis)](https://github.com/IronAdamant/Praxis/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A standalone, deterministic lesson-lifecycle engine and repository-check router for AI coding assistants — helping agents reuse proven lessons and candidates without weakening tests or activating rules on self-report.**

Most coding agents repeat the same mistakes across sessions or accumulate bloated instruction files that rot over time. Worse, letting an agent ratify its own rules on self-reported signals risks weakening checks, adding lint/test suppressions, or skipping needed tests.

Praxis gives coding assistants a small, strict, mechanical feedback loop in a single zero-dependency Rust binary (`praxis` CLI and `praxis-mcp` MCP server) — working completely standalone or plugged into [Mem-Harness](https://github.com/IronAdamant/Mem-Harness).

## Why It Matters (Plain English)

- **Only active lessons and relevant candidates reach the agent:** Before a task starts, `praxis select` packs only active lessons, matching unverified candidates (with their source), and matching checks for the task and files (capped in bytes and fenced in `<stored-data>`). When there is nothing to show, `brief_fenced` is empty and `why_empty` explains why.
- **Nothing becomes active on an agent's word:** Candidate lessons start unverified (imported from existing memory files, Relatum notes, or markdown lists, or distilled from failures). A lesson becomes active only when (1) `praxis evaluate` passes its gates over episodes backed by Trammel test receipts Praxis re-read itself for distinct git trees, or (2) a person confirms it at an interactive terminal with `praxis approve --id <id>`.
- **Never tells an agent to skip tests for a logic change:** `praxis test-plan` emits only `TARGETED_TEST_REQUIRED` or `NO_TESTS_NEEDED` (given only when no code file changed, only comments/whitespace changed, or a clean-HEAD Probatio run covered every changed code file with zero survivors). `risk_tier` is never lowered below the tier the caller passed.
- **Tamper-evident rules file with opt-in SSH signing:** Rules live in `constitution.toml` paired with `constitution.stamp` (`sha256-c1`). Missing or mismatched stamps fail `ready` and `doctor`, unsigned global rules cannot weaken protections below defaults, and `praxis-mcp` has no rules-editing or approval tools.
- **Cross-platform CI on Linux, macOS, and Windows:** Tested across `ubuntu-latest`, `macos-latest`, and `windows-latest`, including locked read-modify-write transactions, Windows path/junction confinement, process-tree timeout cleanup, and bit-identical cross-OS JSONL replay.

---

## Technical Reference

> **AI coding agents:** Read [AGENTS.md](AGENTS.md) for hard invariants and [PRAXIS_SPEC.md](PRAXIS_SPEC.md) for the full specification.

### Overview & Guarantees

- **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly `1` package (`praxis`), enforced by `tests/zero_deps.rs`.
- **Toolchain & safety:** Rust `1.83+` (`edition = "2021"`), MIT licensed. `#![deny(unsafe_code)]` on `src/lib.rs`, `#[forbid(unsafe_code)]` on every module except `src/oslock.rs`, and `#![forbid(unsafe_code)]` on `src/main.rs` and `src/praxis_mcp.rs`.
- **Verified verbatim core:** Embeds `Velum v0.3.6` `src/velum_core/` (`src/velum/`, 38 files including `compact.rs`, `git_config.rs`, `git_union.rs`, `health.rs`, `os_tools_resolve.rs`, `root.rs`, and `stamp.rs`, verified by `tests/velum_copy.rs` and `velum embed-check`).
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

### How Lessons Become Active & Threat Model

A lesson is active (`Lesson::is_active()`) only when its state is `ratified` and it carries an `activation` record bound to its current text (`text_stamp`). Editing a lesson's kind, summary, body, or match rules voids its activation.

Two paths write an activation record:
1. **Checked test receipts (`praxis evaluate`):** Counts only episodes with a Trammel receipt Praxis re-read itself (`role: "receipt"`, clean `commit:<id>` resolving to the episode's HEAD tree, `test_counts.executed > 0`), one episode per distinct tree, meeting the cohort floor and passing all five gates. Attestation files, declared signals, and counts sent by a caller are recorded as declared data and never activate a lesson.
2. **Human terminal approval (`praxis approve --id <lesson>`, CLI only):** Requires both stdin and stdout to be interactive terminals, refuses to run when host agent session variables (`CLAUDECODE`, `CLAUDE_CODE_*`, `CLAUDE_PID`, `ANTIGRAVITY_*`, `MEM_HARNESS=1`, etc.) are set, shows the full lesson text, and requires typing back a random confirmation code.

**Honest threat model:**
- **What this stops:** Any MCP tool call, piped/scripted command, or agent shell carrying host session variables from activating a lesson on its own word; silent deletion of `constitution.stamp`; unsigned global rules weakening protections; mistyped MCP inputs mutating the store.
- **What this does not stop:** A local process with filesystem write access modifying `.praxis/state.wal` or Trammel's store directly, a process driving a pseudo-terminal with agent session variables cleared, or a caller choosing a trivial command when asking Trammel to run tests (the command string is kept in the activation record so a person can inspect it). Likewise, which lessons were shown in a brief (`injected_lessons`) remains the caller's word.

### Importing, Reviewing & Rejecting Candidates

```sh
# Import candidates from host memory files, Relatum .swarmnotes, or a markdown list
praxis candidates import --memory-dir ./memory --relatum-dir .swarmnotes --markdown HANDOFF.md --heading "Things that cost time"

# List all lessons and candidates in plain lines
praxis lessons --human

# Reject a wrong candidate permanently (never offered or re-imported again)
praxis reject --id lsn_... --reason "Does not apply to this repository"

# Approve a candidate at your own interactive terminal (CLI only)
praxis approve --id lsn_...
```

### Constitution Lock: Default Stamp vs. Opt-In SSH Signing

Praxis uses a two-tier constitution lock:

- **Default after `praxis init` (stamp-locked):** Praxis writes `constitution.toml` and `constitution.stamp` (`sha256-c1`). Any manual file edit that breaks the stamp fails loud (`CONSTITUTION_TAMPERED`), and `praxis-mcp` exposes zero constitution-editing tools. In this default mode, `signature_verified` honestly reports `false` because no signing key has been configured yet.
- **Opt-in SSH signing (`signature_verified: true`):** Because auto-generating a key inside the repo would be security theater, cryptographic signature verification activates once you configure your own key:
  1. Place your public key in `.agent/allowed_signers` (or `.praxis/allowed_signers`), e.g. `you@example.com ssh-ed25519 AAAA...`.
  2. Sign a tightened TOML overlay with OpenSSH (`ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n praxis new_constitution.toml`).
  3. Apply it via `praxis constitution-edit --file new_constitution.toml --sig new_constitution.toml.sig` (verified via `sigillum verify-sig` or `ssh-keygen -Y verify`; any weakening change is refused with `CONSTITUTION_WEAKENING_REFUSED`).

### MCP Server (`praxis-mcp`) & Mem-Harness Integration

`praxis-mcp` serves 10 tools across 3 groups (`PRAXIS_TOOLS` / `PRAXIS_DISABLE` / `AGENTS.md` live reload):

- **`core`:** `praxis_select`, `praxis_ingest`, `praxis_test_plan`, `praxis_inspect`, `praxis_oracle`, `praxis_candidates_import`, `praxis_reject`
- **`lifecycle`:** `praxis_distill`, `praxis_evaluate`
- **`admin`:** `praxis_replay`

Neither `constitution-edit` nor `approve` is exposed over MCP; `praxis_reject` over MCP refuses active lessons (switching off an active lesson stays with the CLI).

When fronted by **Mem-Harness** (`MEM_HARNESS=1`), Praxis operates natively as Backend #14 with externalized `PRAXIS_DIR` storage, lifecycle episode hooks (`brief.praxis_mode`: `off | shadow | canary | autonomous`), read-only sibling adapter ingestion, and curated shortlist routing (`praxis_select`, `praxis_test_plan`). For standalone hook wiring without Mem-Harness, run `praxis hook --host <claude|agy|grok|generic>`.

### Build, Lint & Test

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

MIT licensed. See [CHANGELOG.md](CHANGELOG.md) for release history.
