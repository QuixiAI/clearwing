# Clearwing

<img width="400" alt="image" src="https://github.com/user-attachments/assets/c0444f24-32d8-4d62-af66-f1b7d8a123ba" />

> **Fork notice:** This repository is Eric Hartford / [QuixiAI](https://github.com/QuixiAI)'s fork of Lazarus AI's open-source [Clearwing](https://github.com/Lazarus-AI/clearwing) project.

Originally created by Eric Hartford at Lazarus AI; maintained here by Eric Hartford / QuixiAI.

Inspired by Anthropic's Glasswing.  

The challenge:  Produce similar results as Glasswing - using models everyone has access to.

**Autonomous vulnerability scanner and source-code hunter.** Built on
`genai-pyo3`, a native Rust-backed LLM runtime speaking every major
provider (Anthropic, OpenAI, OpenRouter, OrcaRouter, Ollama, LM Studio,
Together, Groq, DeepSeek, MiniMax, Gemini, any OpenAI-compatible endpoint).

Clearwing is a dual-mode offensive-security tool:

- **Network-pentest agent** — a ReAct-loop agent with ~100 bind-tools,
  dual-graph exploration (Asset Graph + Exploration Graph with anchors),
  coverage frontier & 5-point discovery gate, hypothesis/capability ledgers,
  a dedicated Retester agent (negative control + 5-axis counter-argument),
  fail-loop/poll-loop guards, BM25 Tool RAG, and human-in-the-loop
  interception guardrails.
- **Source-code hunter** — a file-parallel agent-driven
  pipeline that ranks source files, fans out per-file hunter agents
  (full-shell or constrained), uses ASan/UBSan crashes as ground
  truth, verifies findings with a 4-axis validator (REAL /
  TRIGGERABLE / IMPACTFUL / GENERAL), runs PoC stability checks
  across fresh containers, optionally generates validated patches,
  and emits SARIF/markdown/JSON/CSV reports with explicit evidence levels
  (`suspicion → static_corroboration → crash_reproduced →
  root_cause_explained → exploit_demonstrated → patch_validated`).
  Features three-band budget promotion, entry-point sharding for
  large files, cross-subsystem hunting, a shared findings pool with
  3-axis root-cause deduplication, multi-turn agentic exploit development,
  and human-in-the-loop exploit elaboration.
- **N-day exploit pipeline** — given CVE IDs, builds the
  vulnerable version, develops working exploits, and validates
  against the patched version to confirm the fix.
- **Reverse engineering pipeline & interactive Ghidra sidecar** — batch-decompiles
  closed-source ELF binaries via Ghidra and reconstructs source with an LLM,
  complemented by an opt-in zero-egress `internal: true` Ghidra REST sidecar
  with SHA-256 upload deduplication and deterministic attack-surface ranking.
- **Traffic recording proxy & immutable evidence store** — standalone MITM
  HTTP(S) recording proxy with SQLite WAL, content-addressed blob spilling,
  async trigram FTS5 search, WebSocket/SSE capture, HAR 1.2 round-trip
  import/export, declarative rewrite rules, sandboxed tamper-hook VM,
  loopback SOCKS5 TCP/UDP & Linux transparent TCP, a Chrome MV3 tab-capture
  extension, and an immutable `md-zip` HTTP evidence store with a
  zero-dependency offline verifier.
- **Defense-in-depth isolation & interception** — per-task `internal: true`
  network with a DNS-pinning HTTP/SOCKS5 egress proxy and dynamic Docker
  bridge/NAT64 `Never`-CIDRs, bearer-authenticated runner separation,
  Kubernetes per-task `NetworkPolicy` with active CNI probes, host-level
  `egress-guard` overlay, Bash AST policy with `alwaysAllowDenylist`,
  dial-time `PinnedDialer` + stateful per-host mutation leases, nonce-framed
  untrusted tool outputs, and containerized stdio / SSRF-hardened remote MCP.
- **Campaign orchestration** — runs sourcehunt across dozens or
  hundreds of repositories from a single YAML config with shared
  budget, checkpoint/resume, and aggregate reporting.
- **Attack-surface management** — passive external discovery (subdomains,
  cert transparency, Wayback, DNS/liveness), a scope-keyed asset inventory
  with `approved_by_operator` anti-scope-drift governance, cooldown-deduped
  async DNS/HTTP enrichment with resolver hygiene, delta detection,
  reliable multi-channel notifications (Slack, Telegram, Email, DingTalk,
  Feishu, WeCom, Webhook with SSRF guards and digest batching),
  KEV/EPSS-prioritized findings, and mass sweeps. See [`docs/asm.md`](docs/asm.md).
- **Responsible disclosure & VDP review** — human-in-the-loop validation
  workflow with MITRE/HackerOne template generation, SHA-3 cryptographic
  commitments for provable priority, timeline tracking, batched disclosure,
  and a 7-criterion VDP pre-submission reviewer.
- **Policy-gated remediation** — standalone typed fix DTOs, report-only or
  transactional apply modes, encrypted rollback snapshots, a host-enforced
  kill switch, sandboxed PoC replay, and an independent three-persona
  fix-quality panel.
- **Operator console, live control & cold archives** — fail-closed FastAPI
  console with HS256 JWT auth, CSP headers, header-only `fetch` SSE with
  `Last-Event-ID` catch-up, `/btw` non-mutating side-questions, detached
  worker live steering, opt-in shared browser CAPTCHA/2FA takeover,
  Telegram ChatBridge with single-use SHA-256 approval nonces, AES-256-GCM
  secret sealing, and SSE-encrypted S3 `.tar.zst` cold task archival.
- **Benchmarking, evaluation & PR review gating** — OSS-Fuzz crash severity
  ladder, live black-box L3 web benchmarks (XBOW/DrostBench with per-build
  random UUID flags, 4-gate partial credit, Wilson 95% CIs, anti-self-judge
  and 3-case falsification battery), preprocessing A/B evaluation, and
  AI PR review gating (default-branch-only config, Scan vs. Gate outcome
  separation, `!fp`/`!accepted_risk` triage recomputation).

**Authorized use only.** Clearwing is a dual-use offensive-security
tool. Run it only against targets you own or have explicit written
authorization to test. Operators are responsible for scope, legal
authorization, and disclosure. See `SECURITY.md`.

## Install

**End users** — install the tagged release straight from GitHub:

```bash
git clone https://github.com/Lazarus-AI/clearwing.git
cd clearwing

# uv sync is recommended because Clearwing pins genai-pyo3 through
# tool.uv.sources in pyproject.toml.
uv sync --all-extras
source .venv/bin/activate  # fish: source .venv/bin/activate.fish

# Interactive setup wizard — menu-driven provider selection,
# credential entry, optional live test, persists to ~/.clearwing/config.yaml
clearwing setup

# Environment check — verifies Python, credentials, Docker daemon,
# external tools, optional extras, and network reachability (--deep adds
# skills catalog, evidence store, isolation self-test, and role routing)
clearwing doctor --deep

clearwing --version   # 1.0.0
clearwing --help      # or: python -m clearwing --help
```

Or skip the wizard and configure directly:

```bash
# Anthropic direct
export ANTHROPIC_API_KEY=sk-ant-...

# Or any OpenAI-compatible endpoint — OpenRouter, OrcaRouter, Ollama,
# LM Studio, vLLM, Together, Groq, DeepSeek, OpenAI:
export CLEARWING_BASE_URL=https://openrouter.ai/api/v1
export CLEARWING_API_KEY=sk-or-...
export CLEARWING_MODEL=anthropic/claude-opus-4

# OrcaRouter (OpenAI-compatible gateway, keys start with sk-orca-):
export CLEARWING_BASE_URL=https://api.orcarouter.ai/v1
export CLEARWING_API_KEY=sk-orca-...
export CLEARWING_MODEL=anthropic/claude-sonnet-4.6
```

See [`docs/providers.md`](docs/providers.md) for provider-specific
recipes and per-task routing.

**Developers** — clone and install the locked development environment:

```bash
git clone https://github.com/Lazarus-AI/clearwing.git
cd clearwing
uv sync --all-extras
source .venv/bin/activate  # fish: source .venv/bin/activate.fish
clearwing --help
```

Requirements: Python 3.10+ and optionally Docker for the Kali container
and SourceHunt execution environments. `genai-pyo3` ships as prebuilt
wheels on PyPI (linux x86_64/aarch64, macOS universal2, windows x86_64,
Python 3.9–3.13), so no Rust toolchain is needed for installation.

SourceHunt uses Docker by default. Deployments with a trusted external
sandbox service can set `CLEARWING_SANDBOX_ENDPOINT` to a Unix socket
(`unix:///run/clearwing/sandbox.sock`) or an inherited full-duplex socket
(`fd://4`). See the [sandbox backend contract](docs/sandbox-backends.md).

## Quickstart

```bash
# Network scan a single target (persists to DB for `history` & `report`)
clearwing scan 192.168.1.10 -p 22,80,443

# Source-code hunt a repo (standard depth — sandboxed LLM hunters,
# adversarial verifier, mechanism memory, variant loop)
clearwing sourcehunt https://github.com/example/project \
    --depth standard

# Proof-carrying hunt — typed facts, obligations, evidence, falsification,
# and auditable finding/rejection/incomplete certificates
clearwing sourcehunt /path/to/project \
    --flow proof \
    --compile-commands compile_commands.json \
    --budget 50

# N-day exploit pipeline — build and exploit known CVEs
clearwing sourcehunt https://github.com/example/project \
    --nday --cve-list CVE-2024-1234,CVE-2024-5678

# Reverse engineering — hunt vulnerabilities in closed-source binaries
clearwing sourcehunt /path/to/binary --reveng --arch x86_64

# Campaign-scale orchestration across multiple projects
clearwing campaign run campaign.yaml

# Responsible disclosure workflow
clearwing disclose queue ./results/sourcehunt/sh-*/
clearwing disclose review

# Generate resumable fix DTOs without modifying the target checkout
clearwing remediate run --repo /path/to/project \
    --findings ./results/sourcehunt/sh-example/findings.json \
    --mode report-only

# Benchmarks — OSS-Fuzz, Web L3, and CVE-Bench (8 win-condition predicates)
clearwing bench ossfuzz --corpus-dir ./oss-fuzz-projects --mode standard
clearwing bench web-l3 ./submission.json
clearwing bench cve-bench ./cve-bench-evidence.json

# Validate the 329+ Hub/Leaf security skills catalog
clearwing skill-audit --mode strict

# A/B test whether preprocessing helps or hurts
clearwing eval preprocessing --project https://github.com/example/project \
    --configs glasswing_minimal,sourcehunt_full --runs 3

# Interactive Textual TUI (slash commands, live streaming, Ctrl+O transcript,
# ApprovalScreen allow/deny/redirect) or autonomous operator with JSON output
clearwing interactive
clearwing operate --target http://127.0.0.1:8080 --goal "Enumerate endpoints" --json

# Non-interactive CI mode with SARIF output for GitHub Code Scanning
clearwing ci --target 192.168.1.10 --output sarif --output-path results.sarif
```

See [`docs/quickstart.md`](docs/quickstart.md) for a fuller walkthrough
including credentials, session resume, and mission-mode operation.

## Proof-carrying sourcehunt (`--flow proof`)

`clearwing sourcehunt` has two separate investigation engines. The default,
`--flow legacy`, uses the file-oriented hunter, verifier, and exploiter
pipeline. The opt-in `--flow proof` engine moves investigation state out of
the model context and into typed, inspectable artifacts:

```text
repository snapshot
  → extracted facts and completeness manifest
  → invariant-oriented candidates and threat models
  → proof-plan obligation graphs
  → bounded mechanical, model, and dynamic actions
  → independent falsification
  → finding, rejection, or incomplete certificates
```

The proof engine uses models for bounded judgments rather than asking one
agent to remember the whole investigation. Its default `local-first` policy
tries the configured `proof_local` route first and escalates an unresolved
atomic question to `proof_frontier`. Exploratory work receives a separate,
bounded share of the action budget and cannot become a reportable finding
without satisfying the same evidence obligations.

For a C or C++ repository, generate `compile_commands.json` from the real
build and run Docker before starting. The path passed to
`--compile-commands` is resolved relative to the target repository. Proof
preflight fails closed when the compilation database or analysis sandbox is
unavailable; it does not silently fall back to lexical extraction or the
legacy engine.

```bash
clearwing sourcehunt /path/to/project \
  --flow proof \
  --compile-commands compile_commands.json \
  --model-routing local-first \
  --structured-budget 90% \
  --exploration-budget 10% \
  --proof-max-actions 200 \
  --proof-max-model-calls 40 \
  --proof-max-dynamic-actions 20 \
  --retain-incomplete-certificates \
  --emit-rejection-certificates \
  --falsify \
  --budget 50 \
  --output-dir ./results/sourcehunt-proof
```

`--budget` is the run-wide monetary cap; omit it or pass `--budget 0` for
the unlimited default. The three `--proof-max-*` flags separately bound all
proof actions, model calls, and dynamic actions. Dynamic validation is
performed only from a typed `--validation-manifest` inside the sandbox; add
`--gvisor` when that runtime is installed for an additional isolation layer.

Each session is written under `<output-dir>/sh-<session-id>/`. Start with
`manifest.json`, which records the engine, snapshot, blind boundary, run
status, spend, action counts, certificate counts, and output index. The
session also retains append-only facts, candidates, obligations, actions,
claims, evidence, derivations, context packets, proof graphs, falsification
results, and content-addressed runtime artifacts. Human and tool consumers
can use `report.md`, `findings.json`, and `findings.sarif`; only accepted
finding certificates appear in JSON and SARIF. Rejected and unresolved work
remains under `certificates/rejections/` and `certificates/incomplete/`.

An exit status of `3` means the proof is incomplete or the run-wide budget
was exhausted. It is a preserved partial investigation, not proof that the
repository is safe and not necessarily a process failure.

See the [FFmpeg proof-flow walkthrough](docs/FFmpeg.md) for an end-to-end
blind C/C++ example, [the design document](docs/sourcehunt_improvement.md)
for the evidence model, and [the evaluation and rollout guide](docs/eval_rollout.md)
before comparing or promoting proof-flow results.

## Running sourcehunt on a local repo (FFmpeg example)

The positional repository argument accepts either a Git URL or a local
checkout. A local checkout is preferable for a reproducible FFmpeg proof run
because it can be pinned to an exact commit and built before discovery:

```bash
git clone https://code.ffmpeg.org/FFmpeg/FFmpeg.git
cd FFmpeg

./configure \
  --cc=clang \
  --cxx=clang++ \
  --disable-doc \
  --disable-stripping \
  --enable-debug=3

bear -- make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu)"

clearwing sourcehunt "$PWD" \
  --flow proof \
  --compile-commands compile_commands.json \
  --model-routing local-first \
  --falsify \
  --budget 50 \
  --output-dir ../results/sourcehunt-ffmpeg-proof
```

This is only the shortest useful invocation. The full walkthrough pins the
known vulnerable parent, preserves a strict blind boundary, captures an
ASan/UBSan build, separates local and frontier model routes, validates with a
typed runtime manifest, and explains every proof artifact. Follow
[`docs/FFmpeg.md`](docs/FFmpeg.md) when reproducing the case or collecting
evaluation results. See [`docs/providers.md`](docs/providers.md) for managed
and self-hosted provider configuration.

## Security, Isolation, Traffic & Operator Platform

Clearwing pairs its scanning and source-hunting engines with production-grade
execution isolation, evidence integrity, and operator controls:

- **LLM reliability, catalog & cache efficiency** (`clearwing/llm/`, `clearwing/providers/`, `clearwing/observability/`):
  process-wide `LLMPool` failover with SQLite-persisted circuit breakers,
  safe-window streaming failover, context-window filtering, health-neutral
  safety-refusal failover, Pydantic-validated model catalog (`catalog.json`)
  with context-tiered pricing and 3-axis runtime routing (`Tier × AuthMethod × Profile`),
  fail-closed unpriced-fallback spend validation, `$0` local-model tracking,
  endpoint-specific prompt-cache affinity with HTTP 410 binding recovery,
  `DynamicBoundary` static/dynamic prompt splitting, Claude 4.x lexical
  compatibility shim, auto-enabled `ToolRAGProjector`, and always-on size-only
  `llm_context` telemetry with pro-rata token attribution.
- **Runtime guardrails, budgets & intercept engine** (`clearwing/safety/intercept/`, `clearwing/agent/`, `clearwing/core/`):
  deterministic `FailLoopDetector` / `PollLoopDetector`, `SubagentCircuitBreaker`,
  graceful 100%-budget tool stripping & 90% subagent spend cutoff, symlink-safe
  `ToolOutputSpiller`, nonce-framed `DataEnvelope` with ZWSP LLM special-token
  neutralization and forensic quarantine ledger, `[Clearwing platform control, not target defense]`
  anti-evasion framing, priority-ordered `DENY > ASK > ALLOW` rules with
  `allow`/`deny`/`redirect` operator decisions, sticky `human_only` asks and
  Turbo mode, Bash AST compound-command matching with `ALWAYS_ALLOW_DENYLIST`,
  8-axis closed-question LLM judge, dial-time `PinnedDialer` + `RedirectCheck`,
  pre-mutation baseline gate & per-host mutation leases, ordered `MiddlewareSlot`s
  with additive-only `SafetyRegistry` + `HostIntegration` seam, and origin-pinned
  assessment User-Agent with offline WAF log corroboration (`scripts/assessment_waf_check.py`).
- **Hardened sandboxes, tmux & egress containment** (`clearwing/sandbox/`, `deploy/egress-guard/`):
  per-task `internal: true` networks behind a DNS-pinning HTTP/SOCKS5 egress
  proxy with dynamic Docker bridge/gateway + NAT64 `Never`-CIDRs and
  worker-unreadable JSONL audit logs, born-confined RoE policy compiler with
  fail-closed disjointness proofs & TOCTOU admission checks, dedicated
  zero-workspace public-web OSINT policy with WAF detection and 2-strike route
  learning, tamper-proof persistent tmux watchdogs (`@cw_completion`, adaptive
  backoff, auto-backgrounding, scanner line folding, push `<system-reminder>`
  diffs), bearer-authenticated runner separation (`CLEARWING_SANDBOX_MODE=required`)
  with async `202 Accepted` OpsControl workload profiles, `tini` init, bounded
  graceful shutdown, `/proc` UID-scan kill-switch + captured-ID timeout teardown,
  strict exec env/argv validation + read-only `PYTHONPYCACHEPREFIX`, Kubernetes
  per-task `NetworkPolicy` with 4 active CNI enforcement probes, bounded SOCKS5
  `nmap` shim, opt-in `dnsmasq`/`ipset` `DOCKER-USER` firewall overlay, startup
  isolation self-test, 33-action provider-neutral browser contract, and
  `scrub_secret_env()`.
- **Skills catalog, epistemics, OPPLAN DAG & CTEM** (`clearwing/core/skills/`, `clearwing/findings/`, `clearwing/evidence/`, `clearwing/agent/`):
  329+ Hub/Leaf security playbooks indexed by a zero-Neo4j SQLite FTS5 +
  optional vector RRF `SkillIndex` (trigger-metadata only) with typed skill
  relations, post-resolution role ACLs, `CapabilityContract`s, `clearwing skill-audit`,
  and retrieval evaluation harness; finding epistemics (`counterevidence`,
  computed-only CVSS 3.1, role-based verifier-verdict immutability), 3-way
  negative-control evidence gate (`O_NOFOLLOW`) & hash-chained custody manifest,
  versioned OPPLAN DAG with `blocked_by`/`any_of`/`required_fact_ids` and
  `revoke_plan_fact`, RoE time-window enforcement, `FinishGate`, atomic workflow
  snapshots, and incremental CTEM delta (`NEW`/`RESOLVED`/`UNCHANGED`/`REGRESSED`).
- **Traffic recording, evidence & wordlists** (`clearwing/traffic/`, `clearwing/evidence/`, `extension/`, `clearwing/wordlists/`):
  `O_NOFOLLOW` local MITM CA, SQLite WAL + content-addressed blob spilling +
  crash-safe async contentless FTS5 trigram search, WS/SSE capture, HAR 1.2
  round-trip import/export, nonce-gated replay, declarative 2-phase rewrite
  rules with keyed-HMAC trace tainting, sandboxed AST `TamperHookVM`,
  `EgressGovernor` noise profiles (`off | quiet | balanced | aggressive`) with
  singleflight GET coalescing and JS bot-checkpoint detection, loopback SOCKS5
  TCP/UDP + Linux `SO_ORIGINAL_DST` transparent TCP, Chrome MV3 tab-capture
  extension, immutable `fsync`'d HTTP evidence store with offline `md-zip`
  verifier, and curated offline micro-wordlists + SHA-256-pinned fetcher
  (`scripts/fetch_wordlists.py`).
- **Exploration rigor, knowledge, MCP & optional Rust acceleration** (`clearwing/data/`, `clearwing/knowledge/`, `clearwing/mcp/`, `clearwing/ghidra/`, `crates/`):
  SQLite-backed `ExplorationGraph` anchored to assets, host/lineage worker
  projection, shared worker trace search, cold-graph compaction, hierarchical
  wrap-up budgets, Active-SLAM `CoverageFrontier`, 5-point `DiscoveryGate`,
  `HypothesisStore`, `CapabilityLedger`, `RetesterAgent`, deterministic
  evidence-gated RSI Loop B lessons (`CLEARWING_RSI_LESSONS=off|shadow|inject`)
  with 3-layer session-stable trajectory redaction (`trajectory_redact.py`),
  embedded offline MITRE ATT&CK / OWASP WSTG / MITRE CWE knowledge pack,
  engagement control-plane MCP server (fail-closed non-loopback bind guards,
  asymmetric-only `RS*`/`ES*` JWT, workspace pinning, SARIF 2.1.0), containerized
  stdio & SSRF-hardened remote MCP clients, optional Rust sharded taint
  prefilter (`crates/clearwing-taint-prefilter`), and an opt-in zero-egress
  Ghidra REST sidecar (`deploy/docker-compose.ghidra.yml`).
- **Operator TUI, Web console, remote control & durable storage** (`clearwing/ui/tui/`, `clearwing/ui/web/`, `clearwing/chatbridge/`, `clearwing/notify/`, `clearwing/archive/`):
  Textual TUI with slash commands, live token streaming, 3-tier run control
  (`Ctrl+C`/`Esc`), `ApprovalScreen` (`allow`/`deny`/`redirect`), Prompt vs
  `Ctrl+O` Transcript toggle, and persisted history; fail-closed FastAPI console
  with HS256 JWT + printed first-boot setup token + `sessionStorage` persistence
  + dynamic post-setup unlock, header-only `fetch` SSE with `Last-Event-ID`
  single-shot cursor recovery and `ActivityOutbox`, live Pause/Resume/Cancel and
  Send/Allow/Deny controls, Asset DSL search, `@[kind#id]` mentions, `/btw`
  side-questions, detached worker steering, opt-in shared browser CAPTCHA/2FA
  takeover, inbound Telegram ChatBridge with single-use SHA-256 approval nonces,
  7-channel reliable notification engine with dial-time SSRF guard and digest
  batching, forward-only SHA-256 DB migrations, AES-256-GCM secret sealing with
  atomic rotation (`scripts/rotate_secrets.py`), and SSE-encrypted S3 `.tar.zst`
  cold task archival with ETag-pinned readback verification.

## Architecture at a glance

```
┌────────────────────────┐      ┌────────────────────────────────┐
│ Network-pentest agent  │      │ Source-code hunter             │
│ clearwing.agent.graph  │      │ clearwing.sourcehunt.runner    │
│  (~100 tools, ReAct,   │      │                                │
│   dual-graph, frontier │      │ preprocess → rank → pool →     │
│   & Retester agent)    │      │   hunter → verify → exploit →  │
│                        │      │   variant loop → auto-patch →  │
│                        │      │   report / PR-review gate      │
└──────────┬─────────────┘      └────────┬───────────────────────┘
           │                             │
           └───────────┬─────────────────┘
                       ▼
┌────────────────────────────────────────────────────────────────┐
│ N-day │ Reveng + Ghidra sidecar │ Campaign │ Disclosure + VDP  │
│ Traffic MITM proxy + Evidence store │ ChatBridge + Web Console │
├────────────────────────────────────────────────────────────────┤
│                        Shared substrate                        │
│  Finding dataclass │ LLMPool + Cache Affinity │ Intercept/AST  │
│  Dual Graphs + RSI │ PinnedDialer + Egress    │ Sandbox + K8s  │
│  Offline Taxonomies│ Context Telemetry + OTel │ Migrations/KMS │
│  Event Bus + SSE   │ Guardrails + Envelopes   │ Seccomp + S3   │
├────────────────────────────────────────────────────────────────┤
│  Bench: OSS-Fuzz + Black-Box Web L3 │ Eval: Wilson CI + Judge  │
└────────────────────────────────────────────────────────────────┘
```

Deep dives live in [`docs/`](docs/):

| Doc | What it covers |
|---|---|
| [`docs/index.md`](docs/index.md) | Landing page + table of contents |
| [`docs/quickstart.md`](docs/quickstart.md) | Full install + first run walkthrough |
| [`docs/providers.md`](docs/providers.md) | OpenRouter / Ollama / LM Studio / vLLM / Together / Groq recipes, per-task routing, env-var precedence |
| [`docs/architecture.md`](docs/architecture.md) | Both pipelines, substrate, capability gating, tool layout |
| [`docs/cli.md`](docs/cli.md) | Every subcommand flag, grouped by workflow |
| [`docs/api.md`](docs/api.md) | API reference (mkdocstrings autogen) |
| [`docs/rsi-contract.md`](docs/rsi-contract.md) | 8-point safety contract for Recursive Self-Improvement (Loop C) |

Once the GitHub Pages workflow ships, docs will be hosted at
<https://lazarus-ai.github.io/clearwing/>.

## Development

```bash
uv sync --all-extras
source .venv/bin/activate  # fish: source .venv/bin/activate.fish
./scripts/verify.sh        # single-command CI parity (ruff, knowledge pack, mypy, pytest)
pytest -q
python scripts/build_knowledge_pack.py --check
ruff check clearwing/ tests/
ruff format --check clearwing/ tests/
mypy --follow-imports=silent \
  clearwing/findings \
  clearwing/sourcehunt \
  clearwing/capabilities.py \
  clearwing/agent/tools \
  clearwing/core
# Optional: build the Rust sharded taint prefilter
cargo build --release --manifest-path crates/clearwing-taint-prefilter/Cargo.toml
# Optional: run Semgrep security invariants
semgrep --config .semgrep/clearwing-rules.yml clearwing/
python -m mkdocs serve --dev-addr 127.0.0.1:8000
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full dev-setup guide and PR
checklist.

## Reporting vulnerabilities

There are two lanes, and they go to different places:

- **Vulnerabilities *in* Clearwing** → GitHub Security Advisories
  (<https://github.com/Lazarus-AI/clearwing/security/advisories/new>).
  See [`SECURITY.md`](SECURITY.md) for scope, SLA, and safe-harbor.
- **Vulnerabilities Clearwing *finds* in someone else's software** →
  that vendor's disclosure channel. `clearwing sourcehunt
  --export-disclosures` generates pre-filled MITRE CVE-request and
  HackerOne templates for every finding at
  `evidence_level >= root_cause_explained`.

## License

MIT. See [`LICENSE`](LICENSE).

[![Star History Chart](https://star-history.dera.page/svg?repos=Lazarus-AI/clearwing&type=Date)](https://star-history.dera.page/#Lazarus-AI/clearwing&Date)
