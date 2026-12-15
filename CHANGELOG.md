# Changelog

All notable changes to Praxis are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-16

### Added
- **Standalone zero-dependency Rust core (`praxis` CLI + `praxis-mcp` MCP server):**
  - Pure `std` Rust `1.83+` (`Cargo.lock` contains strictly 1 package), `#![deny(unsafe_code)]` on `src/lib.rs`, `#[forbid(unsafe_code)]` on every module except `src/oslock.rs`, and `#![forbid(unsafe_code)]` on both binaries.
  - Verbatim embedded `Velum` (`src/velum/`) and `Sigillum` (`src/sigillum_core.rs`) cores verified by hash-stamp tests.
- **Crash-safe persistence & cross-OS hardening:**
  - Append-only CRC32C WAL (`episodes.wal`) + atomic `PRXS` v1 snapshots (`state.snap`) with `flock` (Unix) and `LockFileEx` + transient retry backoff (Windows).
  - Strict read-side non-creation (`#153`) and lock-free Git invocations (`--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`, `#144`).
  - Full Windows path confinement (`\\?\`, `\\.\`, `\\?\UNC\`, NTFS ADS `::$DATA` / `:ads`, trailing dots/spaces, reserved device names, NTFS directory junction / `FILE_ATTRIBUTE_REPARSE_POINT` blocking, and 259-char `MAX_PATH` headroom diagnostics), Win32-OpenSSH `ProgramData` forwarding, and Git-for-Windows POSIX shell resolution.
- **External-RSI lesson lifecycle & anti-Goodhart fitness engine:**
  - Deterministic budgeting & `<stored-data>` prompt-injection fencing (`praxis select`), episode ingestion (`praxis ingest`, `praxis run`), failure clustering (`praxis distill`), 5-gate non-compensatory canary evaluation (`praxis evaluate`), immediate auto-revert breakers, permanent NFKC tombstoning (`praxis tombstone`), domain/Relatum/Mnema promotion (`praxis promote`), and deterministic offline JSONL replay (`praxis replay`).
  - Streaming, memory-capped `praxis run` with concurrent stdout/stderr draining, live forwarding in `--human` mode, and a `2 MiB` head+tail buffer cap per stream preserving early headers and final test-runner summaries.
- **Survivor-driven minimal testing & Reusable Oracle Packs:**
  - `praxis test-plan` anti-erosion lock refusing `WRITE_ZERO_TESTS` without fresh Probatio proof or active exact-contract oracle coverage.
  - Six built-in portable `OraclePack` runners (`readonly_fs_diff`, `cargo_zero_deps`, `diff_suppression_scan`, `path_confinement_probe`, `probatio_fault_pack`, `chisel_always_run`) with clean-HEAD false-positive auto-quarantine.
- **Immutable constitution lock:**
  - Default `sha256-c1` integrity stamp + zero MCP write surface, plus opt-in OpenSSH `allowed_signers` verification and monotonic tightening via `praxis constitution-edit`.
- **8-tool MCP server (`praxis-mcp`) & standalone host hooks:**
  - Strict 3-group tool budget (`core`, `lifecycle`, `admin`) with `PRAXIS_TOOLS` / `PRAXIS_DISABLE` / `AGENTS.md` live reload, plus `praxis hook --host <claude|agy|grok|generic>`.
- **Multi-OS CI & release automation:**
  - GitHub Actions CI matrix across `ubuntu-latest`, `macos-latest`, and `windows-latest` verifying formatting, `clippy -D warnings`, all unit/integration/adversarial tests, and bit-identical cross-OS JSONL replay against `fixtures/macos_replay_bundle.jsonl`.
  - Automated GitHub Release workflow building prebuilt binaries and `SHA256SUMS.txt` for Linux (`x86_64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`).
