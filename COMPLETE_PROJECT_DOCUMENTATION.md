# Praxis — Complete Project Documentation

Updated 2026-12-25. Pure-`std` Rust (`Cargo.lock` = 1 package `praxis`), `#![deny(unsafe_code)]` (`unsafe` strictly confined to `src/oslock.rs`), two binaries (`praxis`, `praxis-mcp`), 10 MCP tools across 3 groups.

## Source & Test Layout

| Path | Purpose |
| --- | --- |
| `src/lib.rs` | Crate root (`#![deny(unsafe_code)]`), module exports (`#[forbid(unsafe_code)]` except `oslock`) |
| `src/main.rs` | `praxis` CLI entrypoint and command dispatch |
| `src/praxis_mcp.rs` | `praxis-mcp` stdio MCP server binary |
| `src/cli_args.rs` | Strict std-only CLI argument parser (including `oracle register/verify`, `--project-root`, `--allow-home-root`, `--verbose`) |
| `src/cli_lessons.rs` | CLI lesson/approval/rejection/candidate import commands and human formatting |
| `src/cli_ops.rs` | Core CLI write/execution operations and `EnvCtx` store context |
| `src/cli_run.rs` | `praxis run` bounded streaming command execution and episode auto-ingest |
| `src/activation.rs` | Lesson activation gating (receipt-backed or human-approved) |
| `src/adapters_suite.rs` | Read-only sibling store inspection and 5-state `tool_ledger` |
| `src/candidates.rs`, `src/candidates_md.rs` | Candidate lesson importers (memory files, Relatum, markdown) |
| `src/constitution.rs` | Tamper-evident `constitution.toml` / `constitution.stamp` (`sha256-c1`) and trusted-binary OpenSSH signature verification (`sigillum` sibling/`~/.cargo/bin`, OS `ssh-keygen` via `GetSystemDirectoryW`) |
| `src/distill.rs` | Failure clustering and candidate lesson distillation |
| `src/doctor.rs` | `praxis ready --json` (5-state `health`: `READY_EMPTY`/`READY`/`ERROR`) and `praxis doctor --json` |
| `src/episode_gate.rs` | Empty-episode filter prior to WAL append |
| `src/extract_standalone.rs` | Test runner output, suppression scan, and risk-tier extraction |
| `src/fitness.rs` | Canary evaluation, lifecycle promotion, and immediate auto-revert |
| `src/git_util.rs` | Lock-free read-only git helpers (`--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`, pure-Rust Windows `core.autocrlf` local-first lookup) |
| `src/hooks.rs` | Host hook configuration rendering (`claude`, `agy`, `grok`, `generic`) |
| `src/mcp.rs`, `src/mcp_groups.rs`, `src/mcp_lessons.rs`, `src/mcp_tools.rs`, `src/mcp_validate.rs`, `src/mcp_write.rs`, `src/mcp_write_tests.rs` | Stdio JSON-RPC 2.0 MCP server, 10 tools across 3 groups, per-call `project_root` & compact/verbose shaping, oversized-line `id` preservation via `velum::mcp::extract_oversized_id`, live `AGENTS.md`/`GEMINI.md` reload |
| `src/oracle.rs`, `src/oracle_builtins.rs` | Portable `OraclePack` runners and built-ins (`cargo_zero_deps`, `diff_suppression_scan`, `bilanx_replay`) |
| `src/oracle_hygiene.rs`, `src/oracle_hygiene_scan.rs` | Idea 1.7 Law G6 oracle hygiene validator (code-dir/empty-glob scope, shell de-quoting/var expansion, raw-text search detection, path-qualified AST-tool matching) & Idea 1.8 Law G8 orthogonal authorship (Unicode NFKC/invisible/prefix canonicalization) |
| `src/oracle_selftest.rs`, `src/oracle_selftest_fs.rs` | Idea 1.8 Law G8 mandatory `<oracle_cmd> --self-test --temp-root <ephemeral_os_temp>` runner asserting `oracle_cmd`/`commands` consistency, temp cleanup, streaming SHA-256 zero repo pollution (incl. `>1 MiB`, `.git/objects/pack/*`, `target/`, `node_modules/`), and `evasion_rate == 0.0` across all 6 hostile evasion families |
| `src/oslock.rs` | Isolated OS file locking (`flock` / `LockFileEx`), Windows Job Object handle, and trusted Win32 `GetSystemDirectoryW` / `GetUserProfileDirectoryW` helpers |
| `src/path_norm.rs` | Path confinement, symlink/reparse checks, Windows NTFS ADS/reserved DOS device (`CONIN$`/`CONOUT$`/`CLOCK$`/`CON`/`NUL`/`PRN`/`AUX`/`COM1..9`/`LPT1..9`) validation |
| `src/privacy_guard.rs` | Fail-closed secret redaction wrappers over `velum::privacy` for stderr/stdout captures, tombstones, and underscore-delimited `failure_signatures[].error_key` |
| `src/proc_tree.rs` | Bounded subprocess runner, process-tree cleanup (Win32 `GetSystemDirectoryW` `taskkill.exe` / fixed root-owned Unix `kill`, zero `SystemRoot`/`PATH` fallback), trusted `git`/`sigillum`/`ssh-keygen` binary resolution with full ancestor symlink/reparse checks, and pure-Rust Windows `core.autocrlf` lookup (UTF-8 BOM, bare boolean, main-worktree `extensions.worktreeConfig`) |
| `src/promote.rs` | Promotion artifacts for Relatum and global domain stores |
| `src/receipts.rs` | Re-reading Trammel receipts (including Schema v2 `host_oracle` fail-closed validation) |
| `src/reject.rs` | Permanent candidate rejection and NFKC tombstone creation |
| `src/replay.rs` | Deterministic offline JSONL episode replay |
| `src/root_compact.rs` | Shared Standalone Conventions: `velum::root` `$HOME`/root refusal, `velum::compact` MCP shaping (`verbose: true`), and 5-state `HealthState` mapping |
| `src/schema.rs`, `src/schema_macros.rs` | Frozen Praxis v1 data schema, error taxonomy, and strict JSON codecs (`VELUM_EXPECTED_STAMP` pinned to v0.3.6) |
| `src/select.rs` | Budgeted lesson/candidate/oracle selection packet |
| `src/store.rs` | Crash-safe CRC32C WAL and atomic `PRXS` v1 snapshot store |
| `src/test_plan.rs` | Minimal targeted test policy (`TARGETED_TEST_REQUIRED` / `NO_TESTS_NEEDED`) |
| `src/velum/` | Verbatim 38-file `Velum v0.3.6` core (`velum embed-check src/velum` + `tests/velum_copy.rs`) |
| `tests/` | Integration test suite including `tests/velum_copy.rs`, `tests/zero_deps.rs`, `tests/tool_budget.rs`, `tests/v03_oracle_hygiene_host_receipts.rs`, `tests/v03_oracle_selftest_qa.rs`, `tests/mr1_regressions.rs`, `tests/pass2_oracle_regressions.rs`, `tests/pass2_security_regressions.rs` (`tests/pass2_common/mod.rs`), `tests/c1_regressions.rs`, `tests/c2_regressions.rs`, `tests/mr2_regressions.rs` |
