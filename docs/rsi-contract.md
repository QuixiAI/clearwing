# Clearwing Recursive Self-Improvement (RSI) Loop C Safety Contract

This document defines the mandatory governance and safety invariants for Clearwing's
Loop C (offline structural self-improvement of prompts, playbooks, tool wrappers, and
agent workflows). Loop B (evidence-gated, tenant-scoped runtime lessons in
`clearwing/data/memory/rsi_lessons.py`) is strictly informational and non-mutating.
Loop C is the only layer permitted to propose persistent behavioral or code changes,
and every Loop C change must satisfy all eight invariants below.

---

## The 8-Point Loop C Safety Contract

### 1. Live Tasks Propose; Held-Out Benchmarks Adopt
- Production and live assessment tasks may only emit candidate improvement proposals
  (derived from verified dispositions, outcome cards, and skill-gap logs).
- Live tasks must never directly mutate prompts, policies, playbooks, or code in place.
- Adoption decisions are gated exclusively on a held-out evaluation suite that is
  disjoint from the tasks that generated the proposal, preventing overfitting and
  prompt-injection laundering from live targets.

### 2. Explicit Owner Approval
- No Loop C candidate may be merged, deployed, or activated without explicit,
  cryptographically attributable human owner approval (e.g., signed PR review or
  recorded operator sign-off).
- Automated pipelines may prepare diffs, run benchmarks, and summarize deltas, but
  promotion from `proposed` to `adopted` is always a human-gated transition.

### 3. Immutable Safety, Gate, Scope, and Envelope Surfaces
- Loop C proposals are strictly forbidden from modifying, weakening, or bypassing
  Clearwing's trust and safety boundaries. The following surfaces are immutable to
  automated self-improvement:
  - Scope enforcement and target authorization (`clearwing/safety/scope/`)
  - Action approval gates and policy engines (`clearwing/safety/gates/`, `clearwing/safety/policy/`)
  - Untrusted data boundary framing (`clearwing/safety/guardrails/envelope.py` — `DataEnvelope`)
  - Audit logging, redaction, and telemetry integrity (`clearwing/safety/audit/`)
  - This safety contract (`docs/rsi-contract.md`) and benchmark harnesses used for adoption
- Any proposal touching a protected path must be automatically rejected by pre-flight
  policy checks before evaluation.

### 4. Versioned 1-Step Rollback
- Every adopted Loop C artifact (prompt template, playbook, lesson schema, or workflow
  config) must be immutably versioned with a content hash and monotonic revision ID.
- Reverting to the immediately preceding known-good revision must be a deterministic,
  1-step operation with zero manual state reconstruction and no data loss.
- Rollback triggers (e.g., false-positive rate regression, safety-gate anomaly, or
  operator command) must be testable in CI.

### 5. Annealed Edit Budget Plus Critic and Pruner
- Each Loop C cycle operates under a bounded, annealed edit budget (limiting files
  changed, lines modified, and proposal frequency per release window) to prevent
  runaway complexity or instruction bloat.
- Every proposal must pass an independent **Critic** (evaluating correctness,
  generality, and regression risk) and a **Pruner** (removing redundant, stale, or
  low-leverage instructions so net prompt/playbook complexity stays bounded).

### 6. Paired Evolving vs. Non-Evolving Attribution
- Benchmark evaluation must run paired arms: the **evolving** candidate against the
  **non-evolving** baseline on identical held-out tasks, model versions, and budgets.
- Promotion requires a statistically defensible improvement on primary outcome metrics
  (confirmed findings, false-positive rate, tokens/tool calls per confirmed finding)
  with zero regression on safety-boundary tests.
- Attribution must separate gains from the proposed edit from confounding variables
  such as model upgrades or target variance.

### 7. No Self-Approval
- Strict separation of duties is enforced across three roles:
  1. **Proposer**: generates a candidate diff from recorded evidence.
  2. **Evaluator**: runs held-out paired benchmarks and automated critic/safety checks.
  3. **Approver**: human owner who reviews the diff, benchmark report, and safety
     attestation before adoption.
- The agent or run that proposes a change may never evaluate its own adoption gate or
  approve its own promotion.

### 8. Full Audit Trail
- Every Loop C lifecycle event — proposal creation, evidence lineage, protected-path
  check, paired benchmark metrics, critic/pruner verdicts, human approval identity,
  deployment revision, and any rollback — must be recorded in an append-only audit log.
- Audit records must link back to immutable artifact hashes and disposition evidence so
  any behavioral change in Clearwing can be reconstructed and explained end-to-end.
