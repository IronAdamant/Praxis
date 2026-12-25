# Changelog

All notable changes to Praxis are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - 2026-12-26

### Added & Hardened (vNext Evolution, Velum v0.3.6 & Adversarial QA)
- **Full 38-File Embedded `Velum v0.3.6` Core (`src/velum/`, `stamp=b69971e0...`):** Synced all 38 verbatim core modules verified via `velum embed-check src/velum` and `tests/velum_copy.rs`.
- **Law G6/G7/G8 Oracle Hygiene, Self-Test & Schema v2 Receipts (`src/oracle_hygiene.rs`, `src/receipts.rs`, `src/adapters_suite.rs`):** Added Law G6/G7/G8 oracle pack hygiene & negative evasion self-test validation, Schema v2 `host_oracle` fail-closed receipt verification, accurate `signals.causal_fix_verified` (true only on clean-HEAD passing Trammel `verify_fix` / `CAUSAL_VERIFIED`), per-call `project_root`, compact-by-default MCP shaping, and 5-state `health`.
- **Trusted OS Execution, Windows CRLF & MCP Framing (`src/oslock.rs`, `src/proc_tree.rs`, `src/constitution.rs`, `src/mcp.rs`):** Resolved `sigillum` strictly from sibling `current_exe().parent()` / canonical OS-home `~/.cargo/bin`, `ssh-keygen` & `taskkill` strictly from `GetSystemDirectoryW` / root-owned Unix system paths (zero `SystemRoot` or `PATH` fallback), and fixed OS `git` with full ancestor symlink checks & local-first Windows `core.autocrlf` (UTF-8 BOM, bare booleans, main-worktree `worktreeConfig`); preserved top-level primitive `"id"` on oversized `>4 MiB` MCP lines and split new integration tests `<500` executable LOC (`163` tests).

## [0.2.0] - 2026-12-18

### Added
- **Verified activation & checked test receipts (`src/receipts.rs`, `src/activation.rs`):** Lessons are active (`Lesson::is_active()`) only when `state == "ratified"` with a valid `activation` bound to the lesson's current text (`text_stamp`). Activation is written only by (1) `evaluate` over episodes with checked Trammel receipts matching the episode's HEAD tree (`test_counts.executed > 0`, one episode per distinct tree), (2) CLI-only `praxis approve --id <lesson>` at an interactive terminal with a typed confirmation code (refusing host agent session env vars), or (3) `promote --target domain` inheriting activation from already-active source lessons.
- **Candidate import, rejection & plain listing (`src/candidates.rs`, `src/candidates_md.rs`, `src/reject.rs`):** Added `praxis candidates import` / `praxis_candidates_import` for host memory markdown folders (`feedback`/`project`), Relatum `.swarmnotes` (`rule`/`convention`/`decision`), and markdown file + heading lists. Imports keep exact source provenance, are idempotent, respect tombstones, and never auto-activate. Added `praxis reject` / `praxis_reject` (MCP refuses active lessons; CLI allows rejecting any lesson) and `praxis lessons` plain-line output.
- **Empty-episode gate (`src/episode_gate.rs`):** `ingest` skips empty episodes carrying no test run, no failure signature, no checked receipt, no injected lesson, and no non-default signal (`kept: false`, `why_not_kept`).
- **`why_empty` & quiet briefs:** `select`, `test_plan`, and `inspect` include `why_empty` whenever their lists are empty; `select` emits an empty `brief_fenced` (`""`) when there are no active lessons, candidates, or checks to show.
- **Strict MCP input validation (`src/mcp_validate.rs`) & locked transactions (`store::transact`):** Unknown/mistyped MCP parameters, unknown `signals` keys, unknown `inspect` sections, and missing `from_log` file paths are refused without mutating the store. All read-modify-write paths (`ingest`, `run`, `distill`, `evaluate`, `revert`, `reject`, `candidates import`, `approve`) run atomically inside `store.lock`.

### Changed
- **Single embedded Velum core (`src/velum/`, 32 files):** Updated verbatim `src/velum/` to the new Velum core (stamp `352250cb82fbb047a5ade911cf73ff6a960dd879fd8d386ddd45530fc0599aa8`, verified by `velum embed-check` and `tests/velum_copy.rs`), removed duplicate `src/sigillum_core.rs` in favor of `crate::velum::stamp` (retaining all 30 stamp conformance vectors in `tests/velum_copy.rs`), and migrated non-secret `random_hex` callers to `id_hex`.
- **Test-plan policy:** Removed `REUSE_ORACLE`; renamed `WRITE_ZERO_TESTS` to `NO_TESTS_NEEDED` and restricted it to non-code/comments-only changes (with `reason`) or clean-HEAD Probatio runs whose `covered_files` cover every changed code file. `risk_tier` in `select` and `test_plan` is never lowered below the caller's tier.
- **Built-in checks:** Removed the four built-in checks that passed regardless of repository contents (`readonly_fs_diff`, `path_confinement_probe`, `probatio_fault_pack`, `chisel_always_run`); kept the two real checks (`cargo_zero_deps`, `diff_suppression_scan`) and failed empty `commands` runs instead of passing. Passing runs on a quarantined check restore it to `active`.
- **Re-recorded replay goldens (intentional):** Updated `fixtures/macos_replay_expected.json` and `conformance/vectors.json` (`replay_vectors`) because episodes without checked test receipts (`evidence`) now remain in `canary` instead of ratifying or graduating on declared signals alone (`ratified: 0, graduated: 0` on the declared-only macOS replay corpus).
- **Plain words & paged inspect:** Replaced private jargon across tool descriptions, help text, briefs, and docs; described every MCP parameter; paged and capped `praxis_inspect` `section: "episodes"` (`limit` default 20, max 100, `offset`).

### Fixed
- **Constitution tamper & global weakening checks:** A missing `constitution.stamp` next to `constitution.toml` now fails `ready`, `doctor`, and store loading with `CONSTITUTION_TAMPERED`; an unsigned global `constitution.toml` cannot weaken protections below built-in defaults (`CONSTITUTION_WEAKENING_REFUSED`).
- **Sibling adapters:** Updated adapters to read actual on-disk layouts (`.adsertio/claims/*.json`, `coordination.jsonl`, `.libellus/agents`, `atlas.bin`) and classify oversized Chisel stores cleanly as `UNSUPPORTED_ENV`.
- **Prose suppressions, process-tree timeouts & path normalization:** Diff suppression scanning inspects only added lines of code files (ignoring markdown/prose); check timeouts terminate the entire child process tree (`src/proc_tree.rs`); `--files` normalizes absolute and differently-cased repo paths; removed flaky wall-clock test assertions and made MCP tests hermetic; removed `python3` from `.github/workflows/release.yml`.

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
  - Append-only CRC32C WAL (`state.wal`) + atomic `PRXS` v1 snapshots (`state.snap`) with `flock` (Unix) and `LockFileEx` + transient retry backoff (Windows).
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
