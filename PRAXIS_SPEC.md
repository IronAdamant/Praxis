# Praxis — Complete Engineering Specification (`SPEC.md`, v0.1.0)

> **Name:** `Praxis` (CLI: `praxis`, MCP server: `praxis-mcp`, Schema `v1`).
>
> **Mission:** A standalone, zero-dependency, pure-`std` Rust **External-RSI Controller, Causal Lesson-Lifecycle Engine, and Reusable-Oracle Router** for autonomous CLI coding agents (Claude Code, Antigravity/AGY, Grok Build, or any generic stdio MCP/CLI host).
>
> **Core Promise:**
> 1. **Tasks actually finish** — agents receive only the tiny, highest-signal proven lessons and reusable verification checks for the exact files and risk tier they are touching.
> 2. **Agents actually learn autonomously without human diff review** — lessons move through `observed → candidate → canary → ratified → graduated | reverted | tombstoned` strictly under multi-objective mechanical selection that cannot be gamed by writing weaker tests.
> 3. **Dramatically less redundant test-building** — pairs survivor-driven minimal testing with cross-project **Reusable Oracle Packs**, graduating repeated prose lessons into 0-token deterministic checks.
> 4. **Bidirectionally independent** — works 100% standalone for any user with zero other IronAdamant tools installed, and plugs cleanly into `Mem-Harness` as **Backend #14** via two surgical hook calls.

---

## 1. Architectural Invariants & Zero-Overlap Boundaries

### 1.1 Hard Engineering Invariants
- **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly `1` package (`praxis`), enforced by `tests/zero_deps.rs`.
- **Rust toolchain:** Rust `1.83` (`edition = "2021"`), MIT licence.
- **Memory safety:** `#![forbid(unsafe_code)]` on every crate root except the isolated OS file-locking module `src/oslock.rs` (matching `Libellus` and `Adsertio`).
- **Verbatim cryptographic cores:**
  - Embeds `Velum/src/velum_core/` verbatim at `src/velum/` (verified against `Velum` `conformance/core-stamps.txt` in `tests/velum_copy.rs`) for 30-rule ReDoS-proof secret redaction, `<stored-data>` prompt-injection fencing, strict JSON/TOML parsing, NFKC Unicode normalization + tombstones, CRC32C/SHA-256/UUIDv7, 5-state `ToolLedgerState`, and MCP stdio framing.
  - Embeds `Sigillum/src/sigillum_core.rs` verbatim at `src/sigillum_core.rs` (verified in `tests/sigillum_copy.rs`) for canonical `sha256-c1` stamps across macOS/Linux/Windows.
- **Zero-LLM core:** Praxis never calls an LLM and never makes network calls. Every selection, attribution, fitness score, promotion, auto-revert, and replay decision is 100% deterministic.
- **Read-side non-creation (`#153`):** Read-only calls (`select`, `inspect`, `test-plan`, `replay`, `doctor`, `ready`, `stats`) MUST NEVER create `.praxis/`, lockfiles, or directories in untouched repositories.
- **Lock-free Git hygiene (`#144`):** Every read-only `git` subprocess MUST pass `--no-optional-locks` and `GIT_OPTIONAL_LOCKS=0`.
- **Fail-loud damage handling & forward compatibility:** Corrupt WAL frames, tampered constitution files, invalid UTF-8, or symlink escapes fail loudly with exact path and error code — never silently reset or skipped. Unknown JSON/TOML keys written by later-generation agents or newer Praxis versions are preserved verbatim on rewrite (with lint warning only) so future models can evolve metadata without breaking stores.
- **Modularity ceiling:** Keep every Rust source module single-purpose and `<= 500 LOC` (code lines) to support parallel swarm authoring with disjoint `write_set`s.

### 1.2 Zero-Overlap Boundary Matrix (Suite Discipline)
Praxis is **strictly read-only** toward all sibling tool stores. It never duplicates or mutates foreign stores:

| Domain | Authoritative Owner | Praxis Interaction |
| --- | --- | --- |
| Symbol graph / code search | `stele-context` | Read-only optional ingest of search trails (`dead_end` / `corrected`) |
| Import map / file wiki / journal | `wikifier` | Read-only optional ingest of modularity alerts / entropy signals |
| Macro architecture / God Nodes | `Atlas` | Read-only optional ingest of `diff-impact` God-Node growth flags |
| Test selection / risk tier / suppressions | `Chisel` | Read-only ingest of `risk_tier`, `suppressions[]`, failure taxonomy, test edges |
| Plans / isolated verify / causal fix | `Trammel` | Read-only ingest of `verify_step` / `verify_fix` receipts & `FailureCapsule`s |
| Mutation testing / seeded faults | `Probatio` | Read-only ingest of `run.json` kill/survivor rates & provenance; emits reusable fault pack templates |
| Claim verdicts / PA-01 trust anchor | `Adsertio` | Read-only ingest of verified/refuted finding counts & Round-2 states |
| Private notes / board / spend / IDEA-16 | `Libellus` | Read-only ingest of `dead-end` capsules & ledger token ratios |
| Shared pass-by-reference rules | `Relatum` | Emits optional export/promotion payloads; never writes `.swarmnotes/` directly |
| Cross-project bitemporal memory / skills | `Mnema` | Emits optional `SKILL.md` draft/tombstone exports; never mutates `~/.mnema` directly |
| Live locks / waves / hand-backs | `CoordinationHub` | Read-only optional ingest of `seam_defect` counts |
| Process supervision | `Vigil` | None (orthogonal) |
| Integrity seals / OpenSSH verify-sig | `Sigillum` | Verbatim `sigillum_core.rs` + `sigillum verify-sig` / `ssh-keygen -Y` for Constitution unlock |
| Security / redaction / fencing / MCP core | `Velum` | Verbatim `src/velum/` |
| **Episode attribution, multi-objective RSI fitness, canary promotion/auto-revert, sub-agent lesson routing, reusable oracle packs, survivor-driven minimal test policy** | **Praxis (Backend #14)** | **Sole owner** |

---

## 2. Dual Operating Modes (Standalone-First + Mem-Harness Native)

### 2.1 Standalone Mode (Zero Sibling Tools Required)
A developer who downloads only `praxis` (with zero other IronAdamant tools) gets the complete autonomous learning and test-reduction loop:
- **Stores:**
  - Project store: `<repo>/.praxis/` (registered automatically in `.git/info/exclude` on first write; overridden by `PRAXIS_DIR`).
  - Global cross-project store: `~/.praxis/` (on Windows `%LOCALAPPDATA%\praxis`; overridden by `PRAXIS_HOME`).
- **Built-in standalone signal extractors (`src/extract_standalone.rs`):**
  - Parses denominator-honest test output (`executed`, `passed`, `failed`, `skipped`) for **Cargo/libtest, pytest, unittest, Jest, Vitest, Go test, and TAP** (failing closed on `executed == 0` or unexpected skips).
  - Scans `git --no-optional-locks diff` for newly added bypass suppressions (`#[allow(`, `#[ignore]`, `.skip(`, `@pytest.mark.skip`, `@ts-ignore`, `eslint-disable`, `//nolint`, `gitleaks:allow`, `--no-verify`).
  - Computes a deterministic baseline risk tier (`R0` / `R1` / `R2`) from diff size, touched path sensitivity (auth/security/lock/config paths), and file fan-out when `Chisel` is absent.
  - Accepts generic JSON attestations (`--attestation <file>`) and raw command exit/log pipes (`praxis ingest --from-log <file>`).
- **Standalone Host Hooks (`praxis hook --host claude|agy|grok|generic`):**
  - Emits ready-to-install hook blocks for Claude Code (`.claude/settings.json`), Antigravity/AGY (`.agents/hooks.json`), Grok Build (canonical CLI/TOML envelope), and generic shell wrappers (`praxis run -- <cmd>`).

### 2.2 Suite / Mem-Harness Mode (`MEM_HARNESS=1`)
When fronted by `Mem-Harness`:
- Honors `MEM_HARNESS_TOOL_PREFIX` (`praxis_`), `MEM_HARNESS_DATA_DIR` (externalizes `.praxis/` under `~/.mem-harness/projects/<repo>-<hash>/praxis/`), and omits standalone setup prose from hints.
- Automatically detects and reads sibling stores read-only via standard env vars (`TRAMMEL_DB_PATH`, `CHISEL_STORAGE_DIR`, `PROBATIO_DIR`, `ADSERTIO_DIR`, `LIBELLUS_DIR`, `SWARMNOTES_DIR`, `MNEMA_HOME`, `ATLAS_DIR`, `COORDINATIONHUB_STORAGE_DIR`).
- Reports honest 5-state `tool_ledger` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`) per sibling adapter so missing siblings never fabricate green signals.

---

## 3. Data Model, Storage Engine & Immutable Constitution

### 3.1 Crash-Safe ACID Storage (`src/store.rs`)
- **Format:** Length-prefixed CRC32C append-only Write-Ahead Log (`state.wal`) with `sync_data`, torn trailing-frame quarantine (moved to `state.wal.<UTC>.torn` with stderr notice), and atomic snapshot compaction (`b"PRXS"` magic + schema version `1` + CRC32C footer written via temp-file + fsync + atomic rename with Windows retry backoff).
- **Concurrency:** Exclusive OS lock (`flock` / `LockFileEx`) on `store.lock` for writers; shared lock for readers with **Ring-1 read-only fallback** (`PermissionDenied` / `ReadOnlyFilesystem` degrades cleanly to lockless snapshot+WAL read while still refusing symlinks and active write contention).
- **Caps:** Single WAL frame `<= 1 MiB`; single lesson body `<= 1,200 bytes`; snapshot compaction threshold `256 frames` or `4 MiB`.

### 3.2 Entity 1: `Episode` (`ep_<uuidv7>`)
Every completed task or sub-agent run records one immutable `Episode` frame:

```json
{
  "id": "ep_019b2c1a-7f10-7000-8000-000000000001",
  "seq": 42,
  "timestamp_ms": 1797312000000,
  "project_id": "sha256:...",
  "host": "claude | agy | grok | standalone",
  "agent_id": "builder-1",
  "role": "builder | runner | critic | debugger | scout | steward | main",
  "provider": "google | anthropic | xai | unknown",
  "model_id": "gemini-4-neon | claude-fable | grok-... | unknown",
  "canary_arm": "treatment | control | none",
  "git_base_tree": "<40-hex>",
  "git_head_tree": "<40-hex>",
  "touched_files": ["src/store.rs", "tests/crash.rs"],
  "languages": ["rust"],
  "risk_tier": "R1",
  "injected_lessons": [
    {"id": "lsn_windows_rename_retry_a1b2", "version": 1, "stamp": "sha256-c1:...", "state_at_inject": "canary"}
  ],
  "injected_oracles": ["orc_readonly_non_creation_c3d4"],
  "brief_bytes": 1480,
  "signals": {
    "gen1_pass": true,
    "gen2_pass": null,
    "attempts": 1,
    "halt_escalate": false,
    "seam_defects": 0,
    "tests_executed": 48,
    "tests_passed": 48,
    "tests_failed": 0,
    "tests_skipped": 0,
    "denominator_honest": true,
    "causal_fix_verified": true,
    "mutation_killed": 12,
    "mutation_survived": 0,
    "mutation_kill_rate": 1.0,
    "tests_cannot_fail": false,
    "suppressions_added": 0,
    "warning_delta": 0,
    "critic_confirmed_p0": 0,
    "critic_confirmed_p1": 0,
    "critic_confirmed_p2": 1,
    "critic_precision": 1.0,
    "god_node_growth": false,
    "modularity_violations": 0,
    "tokens_in": 42000,
    "tokens_out": 3100,
    "prefill_to_decode": 13.55,
    "new_tests_written": 1,
    "redundant_tests_avoided": 4
  },
  "failure_signatures": [
    {
      "sig_hash": "sha256:...",
      "failure_class": "deterministic_regression | intermittent_flake | mutation_survivor | slo_regression | harness_or_fixture_defect",
      "error_key": "os_error_5_atomic_rename_windows",
      "file_glob": "src/store*.rs",
      "resolved_by_episode": true
    }
  ],
  "tool_ledger": [
    {"tool": "chisel", "status": "PASS", "evidence": ".chisel/store"},
    {"tool": "probatio", "status": "PASS", "evidence": ".probatio/run/run.json"}
  ],
  "os_platform": "macos | linux | windows"
}
```

### 3.3 Entity 2: `Lesson` (`lsn_<slug>_<8hex>`)
```json
{
  "id": "lsn_windows_atomic_rename_9f2a1c04",
  "version": 1,
  "is_current": true,
  "supersedes": null,
  "kind": "heuristic | anti_pattern | routing_rule | oracle_candidate",
  "transferability": "codebase_fact | model_heuristic",
  "scope": "repo:<project_id> | domain:<lang_or_topic> | global",
  "state": "observed | candidate | canary | ratified | stale_anchor | graduated | reverted | tombstoned",
  "summary": "Retry atomic temp-file rename with bounded jitter on Windows EACCES/ERROR_SHARING_VIOLATION.",
  "body": "Windows Defender/Search Indexer briefly locks newly written temp files...",
  "anchor_files": ["src/store.rs"],
  "match": {
    "languages": ["rust"],
    "path_globs": ["src/*store*.rs", "src/*fs*.rs"],
    "risk_tiers": ["R0", "R1", "R2"],
    "roles": ["builder", "debugger"],
    "error_keys": ["os_error_5_atomic_rename_windows"],
    "use_for": ["atomic file writes", "snapshot compaction"],
    "do_not_use_for": ["read-only queries", "in-memory tests"]
  },
  "provenance": {
    "source_episodes": ["ep_...", "ep_..."],
    "origin_projects": ["sha256:..."],
    "authored_by_model": "gemini-4-neon",
    "validated_on_models": ["gemini-4-neon"],
    "causal_proof_count": 2,
    "created_at_ms": 1797312000000,
    "updated_at_ms": 1797320000000
  },
  "telemetry": {
    "target_episodes": 10,
    "cohort_rationale": "R1 storage path; standard 10-episode canary set by main agent.",
    "canary_episodes": 12,
    "ratified_episodes": 28,
    "prevented_recurrences": 4,
    "revert_count": 0,
    "zero_catch_streak": 0,
    "last_lift_score": 0.14,
    "per_model_stats": {
      "gemini-4-neon": {"injected": 28, "catches": 4, "zero_catch_streak": 0, "lift": 0.14},
      "claude-fable": {"injected": 0, "catches": 0, "zero_catch_streak": 0, "lift": null}
    }
  },
  "graduated_oracle_id": null,
  "stamp": "sha256-c1:..."
}
```
- **Privacy & Injection Safety:** `summary` and `body` MUST pass `velum::privacy::redact(Strict)` before persistence (rejects leaked secrets/tokens; scrubs absolute user home paths before `domain`/`global` graduation).
- **Permanent Tombstones:** Rejected or twice-reverted lessons record an NFKC + 23-range invisible-stripped + fixpoint-casefolded SHA-256 hash (`velum::unicode::tombstone_hash`) over normalized `(kind, error_keys, summary)`. Any future attempt to re-propose a matching lesson fails closed with `TOMBSTONED_PATTERN`.

### 3.4 Entity 3: `OraclePack` (`orc_<slug>_<8hex>`) — Reusable Verification Primitive
OraclePacks convert recurring mistakes into **reusable, parameterized, 0-token mechanical checks** that travel across tasks and repositories:

```json
{
  "id": "orc_readonly_zero_pollution_4b7e210a",
  "version": 1,
  "kind": "builtin_invariant | probatio_fault_pack | chisel_guard | command_probe | contract_vector",
  "state": "active | quarantined_oracle",
  "scope": "repo:<project_id> | domain:<lang> | global",
  "os_support": ["macos", "linux", "windows"],
  "summary": "Verify read-only CLI/MCP commands create zero files or directories in an untouched git repo (#153).",
  "match": {
    "languages": ["rust", "python", "typescript", "go"],
    "path_globs": ["src/cli*.rs", "src/mcp*.rs", "src/store*.rs"],
    "risk_tiers": ["R1", "R2"]
  },
  "spec": {
    "probe_type": "readonly_fs_diff",
    "commands": ["ready --json", "doctor --json"],
    "assert_zero_new_entries": true,
    "timeout_ms": 15000
  },
  "telemetry": {
    "runs": 44,
    "catches": 7,
    "false_positives": 0,
    "fixture_defect_count": 0,
    "avg_runtime_ms": 180
  },
  "graduated_from_lesson_id": "lsn_readonly_non_creation_...",
  "stamp": "sha256-c1:..."
}
```

**Built-in Portable Oracle Templates (shipped in v0.1.0, zero external deps):**
1. `readonly_fs_diff`: Snapshots repo tree before/after read-only commands; fails if any file/dir created (`#153`).
2. `cargo_zero_deps`: Asserts `Cargo.toml` dependency tables empty and `Cargo.lock` package count == workspace crate count.
3. `diff_suppression_scan`: Fails on newly added lint/test/secret-scanner suppressions in git diff.
4. `path_confinement_probe`: Generates standard traversal (`../`, symlink, Windows `\\?\`, `::$DATA`, trailing-dot/space) inputs for path-accepting functions.
5. `probatio_fault_pack`: Reusable parameterized JSON fault templates handed directly to `probatio mutate patch --faults`.
6. `chisel_always_run`: Reusable glob-to-guard-test mapping suggested/exported to `AGENTS.md` / `Chisel`.

### 3.5 Entity 4: `Constitution` (`constitution.toml` — Immutable Outer Ring)
Lives at `~/.praxis/constitution.toml` (global) and optional `<repo>/.praxis/constitution.toml` (strictly *tightening-only* overlay — project overlay can raise thresholds, never lower them!).

```toml
schema_version = 1

[canary]
max_concurrent_per_scope = 3
# Main agent chooses each canary's cohort size autonomously above the applicable floor:
causal_floor_episodes = 3      # requires causal_proof_count >= 1, non-empty error_keys, or deterministic OraclePack
heuristic_floor_episodes = 7   # soft prose/workflow heuristics without a deterministic mechanical signature
default_episodes = 10
ceiling_episodes = 50
baseline_window = 30
min_baseline_episodes = 5

[gates]
min_recurrence_drop = 0.50
min_gen1_lift = 0.05
max_mutation_kill_drop = 0.02
max_token_ratio_multiplier = 1.15
require_denominator_honesty = true
require_zero_suppressions = true
require_non_increasing_warnings = true

[revert]
max_consecutive_dishonest_runs = 2
immediate_mutation_drop_trigger = 0.05
immediate_gen1_drop_trigger = 0.10
min_episodes_for_gen1_revert = 5
reverts_before_tombstone = 2

[pruning]
zero_catch_window = 30

[graduation]
min_distinct_repos_for_domain = 2
min_catches_for_oracle_graduation = 3
max_false_positives_for_oracle = 0

[budget]
max_brief_bytes = 2400
max_lesson_body_bytes = 1200
max_lessons_per_select = 5
max_oracles_per_select = 3
max_canaries_per_select = 1

[security]
protected_paths = [
  "constitution.toml",
  "constitution.toml.sig",
  ".agent/allowed_signers",
  ".praxis/constitution.toml"
]
require_sig_for_constitution_edit = true
```

**Constitutional Freeze Rule:**
- On startup, Praxis verifies `constitution.toml` against its recorded stamp (and `constitution.toml.sig` via `sigillum verify-sig` / `ssh-keygen -Y` when `allowed_signers` exists).
- **No MCP tool** may edit `constitution.toml`. CLI edits require explicit `--sig <file>` signed by an authorized principal in `allowed_signers`.
- Project overlays are verified monotonically: if a project overlay attempts to weaken any threshold (e.g., `require_zero_suppressions = false`, lowering `causal_floor_episodes` or `heuristic_floor_episodes`, larger `max_mutation_kill_drop`), loading fails closed with `CONSTITUTION_WEAKENING_REFUSED`.

---

## 4. Autonomous External-RSI State Machine & Fitness Math

All state transitions are **pure deterministic functions** over `(Constitution, StoreSnapshot)` — verified by offline replay!

```mermaid
stateDiagram-v2
    [*] --> observed: Ingest high-signal failure / fix / critic catch
    observed --> candidate: Recurrence >= 2 OR causal P0/P1 fix + Velum/Tombstone pass
    candidate --> canary: Slot open; main agent sets target_episodes in [applicable_floor, ceiling]
    canary --> ratified: N >= target_episodes AND ALL 5 conjunctive gates PASS
    canary --> reverted: Immediate breaker tripped OR failed gates at N >= ceiling_episodes
    ratified --> stale_anchor: All anchor_files deleted/renamed in HEAD (auto-paused from select)
    stale_anchor --> ratified: Re-anchored / verified against refactored files
    stale_anchor --> pruned: Unresolved past zero_catch_window
    ratified --> graduated: >= 3 catches + 0 FP OraclePack -> prose evicted (0 tokens!)
    ratified --> reverted: Post-promotion regression breaker tripped
    ratified --> pruned: zero_catch_streak >= 30 (archived, history preserved)
    reverted --> tombstoned: revert_count >= 2 (permanent NFKC hash)
    reverted --> candidate: Edited/refined with new causal proof (if revert_count < 2)
```

### 4.1 Attribution Isolation, Explicit Model Provenance & Autonomous Cohort Sizing
To prevent model-switching from poisoning baselines, prevent cross-model self-attribution confusion, and keep trials clean while giving the main agent full tactical discretion over trial length:
1. **Explicit model provenance (`provider`, `model_id`):** Every episode records the exact host model (`gemini-4-neon`, `claude-fable`, `grok-...`, or `unknown` — never silently merged across distinct models). Every lesson records `authored_by_model`, `validated_on_models[]`, and `per_model_stats`.
2. **Codebase truths vs. model heuristics (`transferability`):**
   - `codebase_fact` (OS/repo/tool invariants and `OraclePack`s): Immediately transferable across all models (reality of the repo does not change when switching from Gemini to Anthropic Fable or future models), while still displaying explicit provenance (`[validated_on: ...]`).
   - `model_heuristic` (workflow/behavioral guidance): Scored and pruned **per `model_id`**. When a new or stronger model starts, unvalidated behavioral heuristics from another model are explicitly tagged `cross_model_unverified (from: <model_id>)` so the new model never mistakes another model's prior runs as its own, and automatically shed for the new model if they show zero lift without deleting them for lighter sub-agent models that still benefit.
3. **Concurrent 50/50 interleaved canary split & matched baseline:**
   - At most `max_concurrent_per_scope = 3` lessons may be in `canary` simultaneously per `(project, scope)`.
   - `praxis select` injects **at most `1` `canary` lesson per episode** (`max_canaries_per_select = 1`) and assigns matching episodes deterministically (`seq % 2`: even = `treatment`, odd = `control`) during active canary windows so treatment $C$ and concurrent control $B$ experience the exact same codebase state and `model_id`.
   - Historical baseline fallback strictly matches `(project_id, risk_tier, role, model_id)` across the most recent `W = 30` non-canary episodes (never mixing `model_id`s silently).
4. **Main-agent cohort autonomy (two-tier SNR floor):** When admitting or adjusting a `canary` lesson (`praxis evaluate --cohort-size N` / `praxis_evaluate {cohort_size, cohort_rationale}`), the **main agent** decides `target_episodes` autonomously (default `10` if omitted), clamped strictly to Constitutional bounds `[applicable_floor, ceiling_episodes = 50]`, with `cohort_rationale` persisted in the WAL:
   - **Causal track (`causal_floor_episodes = 3`):** Applies when the lesson has `provenance.causal_proof_count >= 1`, a non-empty deterministic `match.error_keys`, or an attached `OraclePack` probe.
   - **Heuristic track (`heuristic_floor_episodes = 7`):** Applies to soft prose/behavioral heuristics lacking a deterministic mechanical signature, preventing coin-flip promotion noise.
   - The main agent controls sample size above the applicable floor; it can never waive the 5 promotion gates or revert breakers.

### 4.2 Conjunctive 5-Gate Multi-Objective Promotion (`canary → ratified`)
A `canary` lesson $L$ promotes to `ratified` **if and only if** `canary_episodes >= L.target_episodes` (bounded by `[applicable_floor, ceiling_episodes]`) AND all 5 non-compensatory gates pass:

1. **Gate 1 — Yield / Recurrence Gate:**
   - Every passing episode in $C$ has `denominator_honest == true`, AND either:
     - Targeted `error_key` recurrence rate in $C$ is $\le 0.50 \times \text{rate}(B)$ (or `0` when $\text{rate}(B) > 0$), **OR**
     - $\text{gen1\_pass\_rate}(C) \ge \text{gen1\_pass\_rate}(B) + 0.05$.
2. **Gate 2 — Anti-Weak-Test Gate (Mutation Integrity):**
   - Zero episodes in $C$ have `tests_cannot_fail == true`.
   - If `Probatio` ran on $\ge 3$ episodes in both $C$ and $B$: $\text{mean\_kill\_rate}(C) \ge \text{mean\_kill\_rate}(B) - 0.02$.
3. **Gate 3 — Zero-Bypass & Stability Gate:**
   - $\sum_{e \in C} \text{suppressions\_added}(e) == 0$
   - $\sum_{e \in C} \text{warning\_delta}(e) \le 0$
   - $\text{halt\_escalate\_rate}(C) \le \text{halt\_escalate\_rate}(B)$ and $\text{seam\_defect\_rate}(C) \le \text{seam\_defect\_rate}(B)$
   - $\text{critic\_p0\_p1\_rate}(C) \le \text{critic\_p0\_p1\_rate}(B)$
4. **Gate 4 — Structural Health Gate:**
   - Zero episodes in $C$ report unapproved `god_node_growth == true` or increased `modularity_violations` relative to $B$.
5. **Gate 5 — Token-Efficiency Gate:**
   - If token telemetry exists on $\ge 3$ episodes in $C$ and $B$: $\text{median\_prefill\_to\_decode}(C) \le 1.15 \times \text{median\_prefill\_to\_decode}(B)$.

**Why this beats Goodharting with zero human diff review:** An agent cannot boost Gate 1 by writing weak tests (Gate 2 catches it), adding `#[ignore]`/`.skip()` (Gate 3 catches it), dumping giant monolithic code (Gate 4 catches it), or bloating prompts (Gate 5 catches it).

### 4.3 Automatic Rollback & Permanent Tombstoning
Evaluated on **every `ingest`** (no waiting for end of window):
- Trip immediate revert (`canary` or `ratified` → `reverted`) if ANY of:
  - `2` episodes with `denominator_honest == false` or `tests_cannot_fail == true`
  - Any `suppressions_added > 0` linked to the lesson's target scope
  - `mutation_kill_rate` drops `> 0.05` below $B$ across $\ge 3$ scored episodes
  - `gen1_pass_rate` drops `> 0.10` below $B$ across $\ge 5$ episodes
  - `critic_p0_p1_rate` exceeds `2.0x` baseline across $\ge 3$ episodes
- On revert: increment `revert_count`; restore previous `is_current` version if one exists; if `revert_count >= 2`, transition to `tombstoned` and write permanent NFKC hash so the autonomous loop never re-learns that defective pattern.
- **Code-Drift Auto-Pause (`stale_anchor`):** Repo-scoped lessons may carry `anchor_files[]`. On `select` and `evaluate`, if `anchor_files` is non-empty and **none** of the anchored files exist in `HEAD`, Praxis automatically transitions the lesson to `stale_anchor` and excludes it from active prompt injection until re-anchored or superseded — preventing deleted/refactored files from polluting briefs for 30 tasks.
- **Anti-Survivorship Bias (Crashed / Timed-Out / `Vigil`-Killed / `DISPOSED` Runs):** Whenever a dispatched worker crashes, hits timeout, is terminated by `Vigil`, or is marked `DISPOSED` by `Mem-Harness`, the host hook MUST emit a failure `praxis ingest --terminated-abnormally` (`gen1_pass: false`, `halt_escalate: true`, `failure_class: harness_or_fixture_defect`) bound to the episode's `episode_token` and `injected_lessons[]`, ensuring stalled or killed runs always count against active canaries.
- **Oracle Auto-Quarantine (`quarantined_oracle`):** If an active `OraclePack` fails on an unmodified clean `HEAD` baseline or accumulates `fixture_defect_count >= 2` (refuted twice as `harness_or_fixture_defect`), Praxis immediately sets `oracle.state = quarantined_oracle`, excluding it from `select`, `test-plan`, and `WRITE_ZERO_TESTS` eligibility until fixed and re-verified on clean `HEAD`.

### 4.4 Cross-Repo Scope Firewall & Prompt → Mechanism Graduation
- **Scope Firewall (`repo` → `domain` → `global`):**
  - Every newly captured lesson starts strictly `repo:<project_id>`.
  - Automatic promotion to `domain:<lang_or_topic>` in `~/.praxis/` requires: `ratified` in `>= 2` distinct `project_id`s (with identical normalized `error_key` / `kind`), zero unresolved reverts, and successful `Velum` redaction + repo-path scrubbing (rejects any lesson text containing repo-specific filenames or identifiers outside generic patterns).
- **Prompt → Mechanism Graduation (`ratified` → `graduated`):**
  - When a `ratified` lesson has an associated `OraclePack` that achieves `catches >= 3` and `false_positives == 0` across live or replayed episodes, Praxis sets `lesson.state = graduated`, moves enforcement to `OraclePack`, and **stops injecting the lesson's prose** — freeing brief budget permanently!

### 4.5 Zero-LLM Distillation Boundary (`praxis distill`)
Praxis remains **100% local and zero-LLM** — it never calls any external model API. Instead, `praxis distill` cleanly separates deterministic synthesis from host-agent authoring so all learned data stays local and immediately accessible to any host agent (AGY, Claude Code, Grok Build):
1. **Deterministic auto-drafting (zero LLM):** When recurring episodes carry structured `FailureCapsule` fields (`causal_fact`, `forbidden_dead_end`, `guardrail`, `error_key`) or causal `verify_fix` receipts, `praxis distill` synthesizes typed `candidate` lessons directly on disk.
2. **Structured `pending_distillation` clusters (host-agent readable):** When recurring failures arrive from raw standalone logs without `FailureCapsule`s, `praxis distill` groups them deterministically into compact `pending_distillation` clusters (exact episode IDs, `error_key`, file globs, log snippets). Any active host agent (AGY, Claude Code, Grok Build) can read those local clusters and submit concise typed `Lesson` or `OraclePack` drafts via `praxis_distill` / `praxis_oracle` — while Praxis remains the sole deterministic gatekeeper for Velum redaction, NFKC tombstones, canary trials, fitness math, and auto-revert.

---

## 5. Survivor-Driven Minimal Testing (`praxis test-plan`)

To directly reduce redundant test-building across tasks and repositories, `praxis test-plan` outputs a deterministic minimal testing directive:

1. **Diff Inspection:** Reads touched files and line hunks (`git --no-optional-locks diff --unified=0 <base>`).
2. **Reusable Oracle Match:** Matches `active` (non-`quarantined_oracle`) `OraclePack`s from local + global `~/.praxis/` by `(languages, path_globs, risk_tier)`.
3. **Coverage & Survivor Check:**
   - If `Chisel` + `Probatio` receipts are fresh for the current tree: inspect `diff_impact` coverage and `mutate_diff` survivors.
   - If standalone (no `Chisel`/`Probatio`): check whether touched files have existing mapped tests + matching `OraclePack`s and whether diff touches public signatures or new control-flow branches.
4. **Deterministic Policy Output (Anti-Erosion Hard Lock):**
   - `WRITE_ZERO_TESTS` (**Hard Precondition**): Allowed **ONLY** when fresh `Probatio` mutation proof confirms `0` survivors on every changed line OR an explicit matching `OraclePack` directly verifies the exact touched contract/invariant. **In Standalone Mode without `Probatio` or an exact matching `OraclePack`, `WRITE_ZERO_TESTS` MUST NEVER be emitted** — mere test execution/existence is not assertion proof and would cause silent test erosion under autonomous RSI.
   - `REUSE_ORACLE`: Matching `OraclePack` ID(s) cover the risk pattern (e.g., `#153`, zero-deps, NTFS path checks). **Instruction to builder: invoke the listed `OraclePack`(s) instead of writing bespoke boilerplate tests.**
   - `TARGETED_TEST_REQUIRED`: Lists exact uncovered `file:line` survivors (Suite Mode) or exact changed public/branch hunks (Standalone Mode) requiring minimal surgical assertions (plus `Trammel` `PRE_FIX_RED → POST_FIX_GREEN` if fixing a bug).
5. **Measured Savings:** Every `ingest` records `new_tests_written` and `redundant_tests_avoided` (count of changed files/hunks cleared via `WRITE_ZERO_TESTS` or `REUSE_ORACLE`).

---

## 6. Sub-Agent Selection, CLI Contract & MCP Server (`praxis-mcp`)

### 6.1 Deterministic Sub-Agent Selection (`praxis select`)
Called by main agents (or `Mem-Harness` `SessionStart`/`SubagentStart`) before dispatching work:
- **Inputs:** `--files <csv>`, `--role <role>`, `--risk-tier R0|R1|R2`, `--model-id <id>`, `--provider <provider>`, `--task <summary>`, `--budget-bytes 2400`, `--include-canary true|false`, `--json`.
- **Ranking Formula (pure deterministic, < 5ms):**
  - Filter out `observed`, `candidate`, `stale_anchor`, `reverted`, `tombstoned`, `pruned`, `graduated` (graduated lessons surface strictly as `OraclePack` IDs, never prose!), any repo-scoped lesson whose non-empty `anchor_files[]` are all missing in `HEAD`, and any `model_heuristic` already pruned for the active `model_id`.
  - Filter out any lesson whose `do_not_use_for` tokens match the task/files (`negative-trigger exclusion`).
  - Score remaining `ratified` lessons:
    $$\text{score}(L) = \left(3.0 \cdot \text{glob\_match} + 2.0 \cdot \text{error\_key\_match} + 1.5 \cdot \text{lang\_match} + 1.0 \cdot \text{use\_for\_bm25}\right) \times \left(1.0 + \text{clamp}(\text{model\_or\_global\_lift}, -0.5, 1.0)\right) \times \text{risk\_weight}$$
  - Select up to `max_lessons` (`5`) + at most `1` matching `canary` lesson (respecting deterministic `seq % 2` treatment/control arm) + up to `max_oracles` (`3`) `active` (non-`quarantined_oracle`) `OraclePack`s, strictly bounded by `max_brief_bytes` (`2400` bytes).
  - Emit `<stored-data>` fenced compact summary + pass-by-reference IDs (`id@sha256-c1:...`) + explicit model provenance tags (`[validated_on: ...]` / `[cross_model_unverified: from <model_id>]` so the active model never mistakes prior models' work as its own) + generated `episode_token` (`ep_<uuidv7>`) + `canary_arm` + `test_policy` verdict.
  - **Zero disk writes on `select`** (`#153` compliant; attribution binds when `ingest` records the `episode_token` + `injected_lessons`).

### 6.2 CLI Surface (`praxis`)
Every command outputs one strict JSON object on stdout (`--human` for readable formatting). Exit codes: `0` = ok, `1` = gate failed / tamper / mismatch / revert triggered, `2` = usage / I/O / corrupt store error.

| Command | Mode | Purpose |
| --- | --- | --- |
| `praxis init [--global]` | Write | Initialize `.praxis/` (plus `.git/info/exclude`) or `~/.praxis/` with default `constitution.toml` |
| `praxis ready --json` | Read | Millisecond readiness probe (`ready \| missing \| empty \| damaged \| constitution_tampered`) |
| `praxis select --files ... --role ...` | Read | Deterministic lesson + oracle + test-policy packet & `episode_token` |
| `praxis ingest [--episode-file \| --from-siblings \| --from-log \| --terminated-abnormally]` | Write | Record `Episode` (including crashed/timed-out/`DISPOSED` failure runs), ingest sibling/standalone signals, run immediate revert checks |
| `praxis distill [--dry-run]` | Write | Cluster `observed` failures/fixes into `candidate` lessons (enforcing redaction & tombstones) |
| `praxis evaluate [--dry-run] [--cohort-size N] [--rationale TEXT]` | Write | Run conjunctive 5-gate canary promotion, autonomous main-agent cohort sizing (`[applicable_floor, ceiling]`), auto-revert, zero-catch pruning, & graduation |
| `praxis test-plan [--base HEAD] [--files ...]` | Read | Emit survivor-driven minimal testing verdict (`WRITE_ZERO_TESTS \| REUSE_ORACLE \| TARGETED_TEST_REQUIRED`) |
| `praxis oracle <list\|run\|add\|export>` | Read/Write | List, execute portable `OraclePack`s, register new pack, or export `Probatio`/`Chisel` templates |
| `praxis inspect [--state ...] [--id ...]` | Read | Inspect episodes, lessons, canary progress, tombstones, and attribution lift table |
| `praxis promote --id <id> [--target relatum\|mnema\|domain]` | Write | Emit promotion artifact (or CLI-verified manual promote) with Velum scrubbing |
| `praxis revert --id <id> --reason <text>` | Write | Manually revert a lesson version (increments `revert_count`) |
| `praxis tombstone <list\|add\|check>` | Read/Write | Manage permanent NFKC rejected-pattern tombstones |
| `praxis replay --bundle <path> [--constitution <path>]` | Read | Deterministic offline replay of historical episodes; emits bit-identical state hash + KPI diff |
| `praxis hook --host <claude\|agy\|grok\|generic>` | Read | Emit standalone host hook configuration (for users without `Mem-Harness`) |
| `praxis doctor [--json]` | Read | Verify store, WAL/snapshot CRC32C, constitution integrity, sibling adapter `tool_ledger`, Windows path headroom |
| `praxis mcp [--read-only]` | Server | Run stdio JSON-RPC 2.0 MCP server (identical to `praxis-mcp`) |

### 6.3 MCP Server (`praxis-mcp`) — 8 Tools Across 3 Groups
- **Wire budgets (`tests/tool_budget.rs`):** `tools/list <= 6,500 bytes` (all 8 tools), `initialize` `instructions < 500 bytes`, `MAX_LINE_BYTES = 4 MiB`.
- **Group config:** `PRAXIS_TOOLS` / `PRAXIS_DISABLE` env vars + `AGENTS.md` (`GEMINI.md` fallback) `agent-tools` block with live `notifications/tools/list_changed`.
- **Prompt fencing:** Every read output wrapped in `<stored-data>` via `Velum`.

| Tool | Group | Access | Purpose |
| --- | --- | --- | --- |
| `praxis_select` | `core` | Read | Pull budgeted lesson/oracle/test-policy packet & `episode_token` for main/sub-agent |
| `praxis_ingest` | `core` | Write | Record episode outcome (explicit fields + optional read-only sibling receipt ingest) |
| `praxis_test_plan` | `core` | Read | Compute survivor-driven minimal testing directive (`WRITE_ZERO_TESTS` / `REUSE_ORACLE` / `TARGETED_TEST_REQUIRED`) |
| `praxis_inspect` | `core` | Read | View lessons, canary cohorts, per-lesson lift, tombstones, and store stats |
| `praxis_oracle` | `core` | Read/Write | List/run matching `OraclePack`s or register a new reusable verification pack |
| `praxis_distill` | `lifecycle` | Write | Cluster quarantined observations into typed `candidate` lessons (supports `dry_run`) |
| `praxis_evaluate` | `lifecycle` | Write | Execute 5-gate canary promotion, main-agent `cohort_size` sizing (`[floor, ceiling]`), auto-revert, zero-catch pruning, & graduation (`dry_run?`) |
| `praxis_replay` | `admin` | Read | Simulate policy/constitution changes over recorded episodes offline (zero store mutation) |

---

## 7. Swarm-Executable Module Map (Disjoint `write_set` Waves)

Every module stays strictly single-purpose and `<= 500 LOC`, organized into 4 disjoint swarm waves (verifiable via `coordinationhub validate-wave`):

```text
praxis/
  Cargo.toml                     # zero deps, bins: praxis, praxis-mcp
  rust-toolchain.toml            # 1.83.0
  AGENTS.md                      # single-file agent operational contract
  SPEC.md                        # this specification
  conformance/
    vectors.json                 # cross-OS deterministic fitness, replay & tombstone vectors
  src/
    lib.rs                       # crate root (#![forbid(unsafe_code)] except oslock)
    main.rs                      # CLI dispatch & exit codes
    praxis_mcp.rs                # dedicated praxis-mcp binary entrypoint
    velum/                       # verbatim Velum src/velum_core/ (12 files, SHA-256 locked)
    sigillum_core.rs             # verbatim Sigillum src/sigillum_core.rs (SHA-256 locked)
    oslock.rs                    # isolated unsafe OS flock / LockFileEx + Ring-1 readonly fallback
    git_util.rs                  # --no-optional-locks git runner, tree hashing, diff hunk parser
    path_norm.rs                 # NTFS case/dot/space/ADS/\\?\ + symlink refusal + 260-char guard
    constitution.rs              # TOML loader, monotonic overlay check, OpenSSH verify-sig lock
    schema.rs                    # Episode, Lesson, OraclePack, Tombstone, ToolLedger types & JSON codecs
    store.rs                     # CRC32C WAL, torn-frame recovery, PRXS snapshot, atomic Windows rename
    extract_standalone.rs        # zero-sibling test runner parser (6 runners), diff suppression scan, baseline risk
    adapters_suite.rs            # strictly read-only sibling store readers (Trammel/Chisel/Probatio/Adsertio/Libellus/Atlas/Stele/Mnema)
    distill.rs                   # failure clustering, candidate synthesis, Velum redaction, scope scrubbing
    fitness.rs                   # matched baseline, conjunctive 5-gate math, immediate revert breaker, pruning
    select.rs                    # deterministic ranking, negative-trigger filter, canary slot cap, budget packer
    oracle.rs                    # built-in portable invariant runners + Probatio/Chisel template exporters
    test_plan.rs                 # survivor-driven minimal testing engine
    replay.rs                    # deterministic offline episode bundle loader & simulator
    promote.rs                   # Relatum/Mnema/domain export emitters (zero direct foreign writes)
    hooks.rs                     # standalone claude / agy / grok / generic hook emitters
    mcp.rs                       # 8 MCP tools, 3 groups, AGENTS.md/GEMINI.md live reload, byte budget
    doctor.rs                    # readiness, WAL/CRC check, constitution check, sibling tool_ledger
  tests/
    zero_deps.rs                 # Cargo.lock == 1 package
    velum_copy.rs                # exact Velum core SHA-256 stamp
    sigillum_copy.rs             # exact Sigillum core SHA-256 stamp
    tool_budget.rs               # tools/list <= 6500 B, instructions < 500 B
    readonly_pollution.rs        # #153 zero-file-creation on untouched repos
    anti_goodhart.rs             # adversarial fitness & weak-test gaming suite
    constitution_lock.rs         # tamper & monotonic-weakening refusal tests
    replay_determinism.rs        # bit-identical state hash across repeated replays
    windows_paths.rs             # NTFS ADS, trailing dot/space, \\?\, 260-char, CRLF stamp parity
```

### Swarm Wave Plan (Zero Overlapping `write_set`s)
- **Wave 0a (Frozen Seam Scaffold — 1 fast builder, establishes compilable types before parallel fan-out):**
  - `builder-scaffold`: `Cargo.toml`, `rust-toolchain.toml`, `src/velum/` (copied verbatim from existing local macOS sibling clone `../Velum/src/velum_core/`, verified with `velum embed-check`), `src/sigillum_core.rs` (copied verbatim from existing local macOS sibling clone `../Sigillum/src/sigillum_core.rs`, verified with `sigillum embed-check`), `src/schema.rs`
- **Wave 0b (Foundation — 3 parallel builders, all `cargo check`-clean against Wave 0a):**
  - `builder-os`: `src/oslock.rs`, `src/path_norm.rs`, `src/git_util.rs`
  - `builder-store`: `src/constitution.rs`, `src/store.rs`
  - `builder-extract`: `src/extract_standalone.rs`, `src/adapters_suite.rs`
- **Wave 1 (RSI Brain — 3 parallel builders):**
  - `builder-fitness`: `src/distill.rs`, `src/fitness.rs`, `src/promote.rs`
  - `builder-router`: `src/select.rs`, `src/oracle.rs`, `src/test_plan.rs`
  - `builder-replay`: `src/replay.rs`, `src/hooks.rs`, `src/doctor.rs`
- **Wave 2 (Surfaces — 2 parallel builders):**
  - `builder-cli`: `src/lib.rs`, `src/main.rs`
  - `builder-mcp`: `src/mcp.rs`, `src/praxis_mcp.rs`
- **Wave 3 (Verification & Conformance — 2 parallel builders):**
  - `builder-guards`: `tests/zero_deps.rs`, `tests/velum_copy.rs`, `tests/sigillum_copy.rs`, `tests/tool_budget.rs`, `tests/readonly_pollution.rs`, `tests/constitution_lock.rs`
  - `builder-adv`: `tests/anti_goodhart.rs`, `tests/replay_determinism.rs`, `tests/windows_paths.rs`, `conformance/vectors.json`

---

## 8. Three-Phase Rollout & 3-Round Adversarial Review Plan

### Phase 1 — macOS Standalone Build, Open-Source Corpus Replay & 3 Adversarial Reviews
**Goal:** Build and harden `praxis` + `praxis-mcp` standalone on macOS using your existing local open-source repositories as realistic multi-language corpora.

1. **Swarm Execution:** Run Waves 0–3 on macOS with `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked`.
2. **Real-Corpus Replay Bundle Generation (`fixtures/macos_replay_bundle.jsonl`):**
   - Run standalone extraction + `oracle run` + `test-plan` + simulated multi-episode `ingest`/`distill`/`evaluate` across your macOS open-source repos (covering Rust, Python, TS/JS, Go, C/C++).
   - Export a self-contained portable replay bundle (`episodes.jsonl` + expected final `state_hash` + `sha256-c1` stamps for every lesson/oracle) to carry straight into Phase 2 on Windows 11.
3. **3 Mandatory Adversarial Review Rounds (Phase 1):**
   - **Adversarial Round 1 — Anti-Goodharting & Epistemic Red-Team:**
     - Attack vectors: (a) Lesson boosts `gen1_pass_rate` while dropping `Probatio` kill rate by 3% (MUST fail Gate 2); (b) Lesson causes `#[ignore]`/`.skip()` addition (MUST trip immediate revert); (c) Agent attempts to sneak `executed == 0` green pass (MUST fail denominator honesty); (d) Twice-reverted pattern re-submitted with invisible Unicode / casefolding tricks (MUST hit `TOMBSTONED_PATTERN`); (e) Repo-specific path/secret embedded in a `domain` graduation candidate (MUST be scrubbed/refused by Velum); (f) Project `constitution.toml` tries to weaken global gates (MUST fail closed); (g) Switching `model_id` mid-canary (e.g., `gemini-4-neon` → `claude-fable`) MUST NOT poison baseline matching or falsely attribute prior work to the new model; (h) Simulated worker crash/timeout/`DISPOSED` (`--terminated-abnormally`) MUST count as a failure against active canary denominators (anti-survivorship bias); (i) Deleting all `anchor_files` of a ratified lesson MUST transition it to `stale_anchor` and exclude it from `select`.
   - **Adversarial Round 2 — Security, Crash-Safety & Concurrency Red-Team:**
     - Attack vectors: (a) Truncated/corrupted trailing WAL frame mid-write; (b) 8 concurrent `praxis ingest` writers hammering `store.lock`; (c) Symlink pointing outside repo root inside `.praxis/` or `OraclePack` targets; (d) Prompt-injection breakout (`</stored-data><system>...`) inside lesson body; (e) `> 4 MiB` JSON-RPC line on `praxis-mcp`; (f) Read-only calls on a brand-new git repo asserting zero created files (`#153`) and zero `.git/index.lock` contention.
   - **Adversarial Round 3 — Standalone Independence, Test-Reduction & Determinism Red-Team:**
     - Attack vectors: (a) Run on a clean `PATH` containing **only** `praxis`, `git`, and language test runners (zero other IronAdamant binaries) — verify 100% of core commands, zero-LLM `pending_distillation` clusters, and standalone hooks work cleanly; (b) Verify `praxis test-plan` **refuses** `WRITE_ZERO_TESTS` in standalone mode without `Probatio` or an exact matching `OraclePack`, and emits `WRITE_ZERO_TESTS` / `REUSE_ORACLE` / `TARGETED_TEST_REQUIRED` accurately when backed by proof; (c) Run `praxis replay` 10× and assert bit-identical `state_hash` and `< 5 ms` median `praxis select`.

### Phase 2 — Windows 11 Compatibility, Corpus Parity & Live Standalone Verification
**Goal:** Bring `praxis` + `fixtures/macos_replay_bundle.jsonl` onto Windows 11, achieve 100% cross-OS deterministic parity, and prove it works standalone on real Windows 11 tasks **before** touching `Mem-Harness`.

1. **Cross-OS Determinism Gate:**
   - Build on Windows 11 (`cargo build --release --locked`, `cargo test --locked`).
   - Run `praxis replay --bundle fixtures/macos_replay_bundle.jsonl --json` on Windows 11 and assert the final **`state_hash` matches macOS bit-for-bit** (proving CRLF normalization via `sha256-c1`, path separator normalization to POSIX `/`, and deterministic float/ordering math).
2. **Windows 11 Platform Verification Matrix:**
   - **NTFS normalization (`path_norm.rs`):** Case-folding, trailing dots (`foo.`), trailing spaces, Alternate Data Streams (`file.rs::$DATA` / `:ads`), `\\?\` verbatim prefixes, reserved device names (`con`, `nul`, `aux`, `prn`), and `>= 259`-char path refusal with clear fix message.
   - **Locking & Atomic Writes:** `LockFileEx` contention test + Ring-1 read-only fallback + bounded retry on `ERROR_ACCESS_DENIED` / `ERROR_SHARING_VIOLATION` during atomic snapshot rename under Windows Defender/Search Indexer.
   - **Shell & Subprocess Hygiene:** PowerShell 5.1 UTF-8 safety (no UTF-16 BOM surprises), Git-for-Windows `sh.exe` resolution (never WSL `System32\bash.exe`), `git --no-optional-locks`.
3. **Standalone Live Burn-In on Windows 11:**
   - Wire `praxis hook --host claude` / `praxis hook --host agy` standalone (without `Mem-Harness`) on a test repo, run real tasks end-to-end, verify `select → work → ingest → distill → evaluate → test-plan` works cleanly on Windows 11.

### Phase 3 — `Mem-Harness` Integration (Backend #14) + Bidirectional Independence + 3 Adversarial Reviews
**Goal:** Wire Praxis into `Mem-Harness` as **Backend #14** with minimal coupling, while guaranteeing both systems work independently.

1. **Surgical `Mem-Harness` Changes (Strictly Minimal):**
   - `crates/mh-core/default-harness.json`:
     - Register `praxis` backend (`praxis-mcp`, externalized `PRAXIS_DIR` under `~/.mem-harness/projects/<repo>-<hash>/praxis/`).
     - Add negative-trigger routing (`do_not_use_for` -> `route_to`):
       - "private note / task board / spend" → `libellus` (not `praxis`)
       - "project rule / convention" → `relatum` (not `praxis`)
       - "cross-project semantic recall" → `mnema` (not `praxis`)
       - "which lessons/oracles apply to this task / do I need new tests / record learning episode" → `praxis_select`, `praxis_test_plan`, `praxis_ingest`
     - Add `praxis_select` and `praxis_test_plan` to curated shortlist config (keeping total `tools/list` under ~22 KB).
   - **2 Lifecycle Hook Integrations in `mh-hooks`:**
     - **`SessionStart` / `SubagentStart` / `harness_template`:** When `brief.praxis_mode != "off"` and `praxis` binary is present, invoke `praxis select --files ... --role ... --risk-tier ... --budget-bytes 2400 --json`, append its fenced pass-by-reference packet inside Mem-Harness's 9,500-char start ceiling, and attach `episode_token` to sub-agent context. If `praxis` is missing, degrade silently (`NOT_INSTALLED` in `tool_ledger`, zero errors).
     - **`SubagentStop` / `Stop` / `DISPOSED`:** Invoke `praxis ingest --from-siblings` on normal completion and `praxis ingest --terminated-abnormally` whenever a sub-agent times out, crashes, is killed by `Vigil`, or is marked `DISPOSED` (in `"shadow"` mode: logs episode + simulated decisions only; in `"canary"` / `"autonomous"` mode: runs `distill` + `evaluate`). Never blocks `Stop` on transient errors.
   - **Docs sync:** Update `Mem-Harness` `README.md`, `AGENTS.md`, `DESIGN.md`, and GitHub description to reflect all **14 fronted backends** (11 original + `Mnema` #12 + `Atlas` #13 + `Praxis` #14) plus `Velum` shared core.
2. **Staged Activation Inside `Mem-Harness`:**
   - Default `brief.praxis_mode = "shadow"` for first ~20 real tasks (verify telemetry & zero regressions) → switch to `"autonomous"` for fully hands-off canary promotion/reversion.
3. **3 Mandatory Adversarial Review Rounds (Phase 3):**
   - **Adversarial Round 1 — Integration & Zero-Overlap Red-Team:** Verify `harness_status` reports `0 ignored_disable`, clean 5-state `tool_ledger`, brief never exceeds 9,500 chars even with full `Relatum` + `Libellus` + `Adsertio` + `Praxis` sections, and `Praxis` never writes into `.trammel/`, `.chisel/`, `.probatio/`, `.adsertio/`, `.libellus/`, `.swarmnotes/`, or `~/.mnema/`.
   - **Adversarial Round 2 — Bidirectional Independence Red-Team:**
     - Remove `praxis` binary → verify `Mem-Harness` operates at 100% health with `praxis: NOT_INSTALLED`.
     - Remove `Mem-Harness` + all 13 other binaries → verify `praxis` + `praxis-mcp` + standalone hooks operate at 100% health for an outside user.
   - **Adversarial Round 3 — Multi-Host & Cross-Model Red-Team:**
     - Verify identical externalized store sharing across **Claude Code**, **Antigravity (AGY)**, and the canonical generic CLI/Grok-Build hook adapter; verify explicit `(provider, model_id)` attribution, `codebase_fact` vs `model_heuristic` transferability, explicit `[validated_on: ...]` / `[cross_model_unverified: ...]` tags, and zero `PreToolUse` latency regressions (`< 25 ms`).

---

## 9. Distribution, Acceptance Gates & CI Commands

### 9.1 Packaging & Distribution
- **Phase 1–2 default:** Native prebuilt archives (`praxis`, `praxis-mcp`) for macOS (`arm64`/`x64`), Windows (`x64`), and Linux (`x64`/`arm64`) with `SHA256SUMS` (plus `cargo build --release --locked`), matching `Adsertio`/`Mnema`/`Atlas`.
- **Optional `npm/` launcher & registry packaging:** Deferred to agent/operator discretion after Phase 3 `Mem-Harness` integration is live — do not block Waves 0–3 on npm wrapper scaffolding.

### 9.2 Acceptance Gates & CI Commands

Every phase PR must pass all gates with zero warnings:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

**Required Automated Tests:**
- `tests/zero_deps.rs` (`Cargo.lock == 1` package)
- `tests/velum_copy.rs` & `tests/sigillum_copy.rs` (exact upstream SHA-256 stamps)
- `tests/tool_budget.rs` (`tools/list <= 6,500` bytes, `instructions < 500` bytes)
- `tests/readonly_pollution.rs` (`#153` zero files created on untouched repos)
- `tests/anti_goodhart.rs` (all 5 conjunctive gates, immediate revert breakers, NFKC tombstone resurrection block)
- `tests/constitution_lock.rs` (tamper & monotonic-weakening refusal)
- `tests/replay_determinism.rs` (cross-OS macOS ↔ Windows 11 bit-identical `state_hash`)
- `tests/windows_paths.rs` (NTFS ADS, trailing dot/space, `\\?\`, 260-char guard, `LockFileEx`)
