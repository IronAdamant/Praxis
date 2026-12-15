# Changelog

All notable changes to Praxis are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-16

### Fixed
- **Windows same-drive path confinement bypass:** Skip bare `Component::Prefix(_)` before `fs::canonicalize` in `path_norm::resolve_rel` so same-drive absolute paths cannot resolve to CWD on Windows and always fail closed with `PATH_CONFINEMENT`.
- **Cross-OS MCP confinement parity:** Reject Windows drive-letter and UNC paths (`C:\...`, `\\?\...`, `\...`) with `PATH_CONFINEMENT` in `praxis-mcp` (`praxis_ingest` `from_log` and `read_confined`) identically on Windows, macOS, and Linux.
- **MCP `praxis_test_plan` in non-git / unborn-`HEAD` workspaces:** Match CLI `praxis test-plan` by passing an empty diff override when outside a Git repo or before an initial commit (`#153` zero-file non-creation preserved).
- **Windows `.cmd`/`.bat` shim resolution in `praxis run` & oracles:** Resolve bare `PATH` shims (`.exe`, `.com`, `.cmd`, `.bat` such as `npm`, `pnpm`, `npx`, `yarn`) in `git_util::resolve_cmd_bin` while keeping Git-for-Windows `sh.exe` precedence and WSL `bash.exe` refusal.
- **Windows `praxis run` crash detection & console UTF-8 streaming:** Classify Windows NTSTATUS error exit codes (`0xC000_0000..=0xCFFF_FFFF`, e.g. `STATUS_ACCESS_VIOLATION` / `STATUS_CONTROL_C_EXIT`) as abnormal termination (`halt_escalate = true`) while keeping ordinary `-1` normal, and buffer split multi-byte UTF-8 chunks in `drain_pipe` for Windows console (`--human`) streaming.
- **Modern Rust Clippy compatibility:** Cleaned up 7 newer-rustc Clippy `-D warnings` lints while staying clean on Rust `1.83.0` MSRV and within the 500-LOC module ceiling.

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
