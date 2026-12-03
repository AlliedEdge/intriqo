# Phase 2 — Shared LLM reasoning infrastructure

Implemented 2026-12-03. Scope stops at the shared foundation: the Investigation Agent remains the only production specialist implementation. No new autonomous loop, action executor, Policy Engine, migration, Redis, WebSocket, C++ or React changes were introduced in this phase.

## Architecture and compatibility

The Phase 0 audit, Phase 0.5 security report, Phase 1 foundation report, registry, execution/evidence contracts, scoped session, lease lifecycle, tools, configuration and tests were reviewed as the starting point. The existing `AgentOrchestrator`, `AgentRegistry`, `InvestigationAdapter`, deterministic investigator and Control Plane finding transaction remain the execution path.

```mermaid
flowchart LR
    O[Existing orchestrator and lease] --> S[ScopedSession]
    S --> D[Deterministic investigator]
    D --> R[Optional shared ReasoningEngine]
    R --> C[Bounded context and versioned prompt]
    C --> P[Configured provider adapter]
    P --> V[Schema, evidence and consistency checks]
    V --> F[Non-authoritative reasoning receipt]
    F --> S
    S --> CP[Existing finding transaction and independent validation]
```

`INTRIQO_LLM_CONFIG` enables optional enrichment immediately before submission. Without it, deterministic behavior is unchanged. A configured but unavailable, rejected, incomplete or timed-out reasoning request gets an explicit receipt in `finding_metadata.reasoning`; its status is independent of the deterministic finding status. Generated summaries never replace deterministic findings, confidence, grounding or evidence. A successful deterministic finding with `reasoning.status=TIMED_OUT` means exactly that: deterministic work succeeded and reasoning timed out.

The shared heartbeat remains running during reasoning. Cancellation, task deadlines and lease loss are checked before dispatch, during transport checkpoints and before persistence. Lease loss blocks submission. Completed-task replay uses the persisted receipt rather than generating again. The existing finding acknowledgement reconciliation remains intact. Oversized optional receipts drop the generated output with `PERSISTENCE_BUDGET` instead of crowding out deterministic evidence.

Phase 1 `requires_llm=False` remains correct: this implementation does not require an LLM to perform its deterministic job. Optional reasoning enrollment is a separate operator-owned profile. Three prepared role profiles do not register nonexistent agents or expand Control Plane routing.

## Public interfaces

- `Provider.generate(ProviderRequest, checkpoint) -> ProviderResponse`: model identity, separate system/user messages, JSON schema, output limit, timeout and optional temperature. Responses contain generated text, completion classification and nullable input/output usage. `health()` reports observed UNKNOWN/AVAILABLE/UNAVAILABLE state; `close()` releases transport resources.
- `ReasoningEngine.reason(context, result, session, request=...) -> ReasoningReceipt`: requires the actual registered agent identity, its scoped session and a verified live lease. It validates supplied evidence, selects an enrolled model, builds context, renders a prompt and validates one bounded generation. It performs no database query and executes no proposed tool.
- `ModelRegistry.select(agent_type, agent_id)`: explicit enrollment and model ordering. Unknown capabilities, unknown context windows, mismatched provider classification, disabled models and hosted use without profile opt-in are ineligible. Selection never performs an unvalidated runtime model fallback after provider failure.
- `PromptRegistry.register(Prompt(...))`: trusted application configuration can install new role/version pairs without changing the engine. Versions cannot overwrite existing entries. Profiles select a version; missing versions fail closed. This is a code-level extension point, not an untrusted prompt-file loader.
- `ReasoningTools.invoke(proposal, context, session)`: an explicit trusted-application call, not an automatic engine loop. Registered `get_event` and `get_incident` tools wrap existing deterministic tools. Strict inputs, bounded outputs, matching resource identity, declared agent capabilities, task scope, live lease, four-call session limit and audit records apply.

The agent package adds `pydantic>=2.7,<3`. HTTPX was already present and is reused for both providers. No provider SDK or new Control Plane dependency is added. Public JSON schemas are `contracts/agents/reasoning_output_v1.json` and `reasoning_receipt_v1.json`. The Control Plane packages an identical receipt schema and validates it without importing the agent runtime. Parity tests guard drift. Existing findings without reasoning retain their contract.

## Configuration

Copy `agents/config/reasoning.example.json` to an operator-owned file outside evidence/input directories. It deliberately contains disabled models with unknown capabilities and no context-window assertion. Do not enable placeholders. No models are downloaded or inferred from a model name.

For an installed Ollama model:

1. Verify its exact returned model identifier, JSON-schema support, context capacity and output capacity against your installation.
2. Set `model_id`; declare `capabilities: ["structured_json", "evidence_reasoning"]` and `structured_modes: ["json_schema"]`. Add `tool_proposals` only if desired. `temperature` may be configured only with the corresponding declared capability.
3. Set `context_window_tokens`, `input_budget_bytes`, `max_output_tokens`, `timeout_seconds`, and optionally `requests_per_minute`; set `enabled: true`.
4. Enable only the `INVESTIGATION` profile, set `agent_ids: ["investigation_agent"]`, and `models: ["local-review"]`. Other profiles remain disabled. Keep `allow_hosted: false` for local-only operation.
5. Set `INTRIQO_LLM_CONFIG` to the absolute configuration path and launch the existing worker with its usual Control Plane URL and worker token.

Budget example, **only if the installed model supports these limits**: `context_window_tokens: 32768`, `input_budget_bytes: 24000`, `max_output_tokens: 2048`, `timeout_seconds: 30.0`, `requests_per_minute: 10`. Input bytes plus output tokens plus 1,024 framing reserve must fit the configured context window. The byte bound is intentionally conservative rather than an exact tokenizer calculation.

For OpenAI, use `kind: "openai"`, the pinned URL `https://api.openai.com/v1`, and `credential_env: "INTRIQO_LLM_OPENAI_API_KEY"`. Supply that environment variable from your secret manager, never in JSON, prompts or shell history. Configure a supported **exact model snapshot** and verify its capabilities/limits; aliases returning a different model name fail closed. Enable `hosted-review`, enroll it in the profile, and explicitly set `allow_hosted: true`. Set optional `input_cost_per_million` and `output_cost_per_million` from your applicable pricing if estimates are wanted; omitted prices remain unknown. Disabled model providers are not initialized and do not require credentials. Remove unused enabled hosted models if their missing credentials should not disable startup configuration.

The host launcher forwards only the dedicated provider key, config path and existing allowlisted worker settings. Database credentials and JWT signing keys remain excluded. Any invalid configured startup produces an unavailable/enrollment-denied receipt without network generation; absence of a config path means reasoning is simply off.

Adapters use HTTPX with environment proxies disabled and redirects disabled. Ollama is restricted to loopback HTTP endpoints; hosted credentials are bound to the official HTTPS endpoint. Adding a provider means adding a trusted adapter and extending the explicit configuration kind/endpoint policy, not accepting an arbitrary URL from evidence.

The Ollama adapter sends `/api/chat` with `stream:false`, schema `format`, `num_predict`, and optional temperature. The OpenAI adapter uses Responses with `store:false`, strict `text.format`, and `max_output_tokens`. Hosted schema wire reduction removes selected validation bounds for compatibility; application validation keeps them. Neither adapter sends executable tool definitions. Refusals, incomplete output, unexpected native tool calls and model mismatches are explicit failures. Returned internal reasoning items are discarded.

API references reviewed: [Ollama chat](https://docs.ollama.com/api/chat), [OpenAI Responses create](https://developers.openai.com/api/reference/resources/responses/methods/create), and [structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs). `store:false` is not a claim about all provider retention policies; hosted use still transmits redacted evidence to the configured provider.

## Context and validation

Context contains only authorized EvidenceRecords and validated grounding supplied by the session. Arbitrary task descriptions and context dictionaries are not forwarded. Records are deduplicated by reference/hash, conflicting identity is rejected, and primary task records precede incident-expanded records with deterministic timestamp/reference ordering. Whole records are included or excluded, never sliced mid-observation. Exclusions retain identifiers and `CONTEXT_BUDGET`; known gaps and contradictions are mandatory. If even the mandatory package does not fit, no request is sent.

The package preserves evidence references, source environment, observed and collection timestamps, detection attributes, and the **original** content hash. Redacted projections are marked; the original hash is provenance, not a claim that the redacted projection hashes identically. Byte accounting includes the rendered system/user payload and separately transmitted output schema.

System instructions are constructed from trusted constants and registered role purposes. User content is serialized into separately labeled TRUSTED TASK METADATA, UNTRUSTED EVIDENCE, AGENT REQUEST and EXPECTED OUTPUT CONTRACT sections. Evidence/request text never becomes template source or system instructions. Redaction covers configured worker/provider secrets, common credential keys, bearer/JWT/API-key patterns and private-key blocks. The original deterministic evidence remains in its existing protected persistence path; this is provider-boundary redaction, not a rewrite of source evidence.

Validation stages:

1. Strict JSON rejects duplicate keys, nonfinite values and oversized text. Pydantic rejects unknown fields, wrong types, lengths, enums and schema versions.
2. Every citation must refer to evidence actually included in this request, not just evidence authorized elsewhere. OBSERVED and DERIVED claims require citations. UNKNOWN/UNSUPPORTED claims cannot assert high confidence.
3. Known omissions/contradictions cannot become SUFFICIENT or LOW-uncertainty results; missing information must be disclosed. No supplied evidence requires INSUFFICIENT. Tool proposals must pass capability and scope checks without being executed.
4. `policy_authorization` remains `NOT_EVALUATED`. No output status grants authority. The Control Plane independently checks receipt identity, structure, references, exclusions, validation-stage consistency, tool proposal scope and evidence limitations before persistence.

These checks establish structural and reference consistency, **not factual entailment or complete semantic correctness**. A model can cite a real record while misinterpreting it. Concise explanations and ordinal LOW/MODERATE/HIGH/UNASSESSED confidence are auditable proposals, not calibrated statistical probabilities. Hidden chain-of-thought is neither requested nor persisted.

## Reliability, observability and performance

At most three configured attempts (default two) share a request deadline. Connect failures and selected transient/rate-limit responses can retry with bounded exponential jitter and Retry-After handling. Read timeouts, malformed output, authentication errors and invalid citations do not retry automatically. A provider circuit opens for 30 seconds after three counted transient/timeout failures. RPM admission, circuits and metrics are process-local; multiple workers need operator-level aggregate budgeting. There is no hidden cross-model retry.

Requests and tool calls log IDs, role/provider/model/version, duration, usage, retry/error categories and validation stages, not full prompts, payloads, model explanations or credentials. The finding audit stores a compact reasoning receipt summary without generated output. `engine.metrics.snapshot()` exposes counters, durations, token totals, context utilization total, failure rate and schema rejection rate. `engine.health()` exposes observed provider health and circuit state. These are library/process metrics, not a newly deployed monitoring backend.

Hosted cost estimates use configured rates and returned token counts, including rejected outputs where usage is available. Cached-token discounts, special token classes, provider charges for failed attempts, and undisclosed usage are not inferred. Rates must be maintained by operators.

Transport size and per-operation time limits bound ordinary HTTP work; checkpoints check cancellation/deadline between chunks and processing steps. Tool read budgets pass remaining time to the existing Control Plane client using a thread-local deadline, so heartbeat timeout settings are unaffected. An in-flight synchronous socket wait or trusted Python tool cannot be forcibly cancelled; late output is rejected. A pathological server can exceed an intended wall-clock budget between checkpoints. Process isolation would be needed for hard preemption of hostile plugin code; this phase does not claim that sandbox.

Context construction repeatedly renders at most 128 whole records. This favors clear bounded behavior over maximum throughput. Provider latency dominates expected execution time. No latency benchmark with an actual model was possible in this environment; mock test runtime is not a model performance claim.

## Threat model and remaining limitations

| Threat | Implemented boundary | Residual limitation |
| --- | --- | --- |
| Direct/indirect prompt injection in requests, payloads or reports | Trust-separated messages, fixed instructions, scoped evidence, output validation, no automatic tool calls | Injection can still corrupt prose or interpretation; reviewers must not treat proposals as verified truth |
| Forged citations/context manipulation | Hash validation, task scope, explicit exclusions, citation membership and independent consumer checks | Hashes establish content identity, not truth of source observations |
| Secret leakage | Exact-secret and pattern/key redaction, credential headers only, sanitized logs, hosted opt-in | Unknown/encoded/obfuscated secrets and sensitive noncredential data may evade redaction |
| Tool/action misuse | Two explicit read tools, strict contracts, capability/scope checks, live lease, bounded calls, audit | Trusted Python integrations remain privileged; no hostile-code sandbox |
| Provider impersonation/SSRF | Pinned HTTPS hosted URL, loopback-only local URL, no redirects/proxies, exact returned model check | A compromised local host/service or provider cannot be made trustworthy by checking a model-name string |
| Excessive usage/model switching | Input/output budgets, bounded retries, rate admission/circuit, profile enrollment, declared capabilities | Capability declarations are operator assertions; no model certification, distributed quotas or hard spend cap |
| Provider failure/cancellation/lease loss | Separate receipt status, deterministic fallback, live heartbeat, final checkpoint | Synchronous I/O cancellation is cooperative; unknown usage may incur cost |

All four role prompts exist; only Investigation is implemented. No policy authorization, autonomous investigation loop, unrestricted retrieval, generated SQL/shell/Python, or automatic response action was added. Deployment still needs model-specific evaluations, data-governance review for hosted evidence, transport/retention configuration and operational monitoring. No claim of complete prompt-injection prevention or universal production readiness is made.

## Verification

Mandatory tests use deterministic provider mocks and HTTPX mock transports. Coverage includes role/version/profile/capability checks, trust separation, secret redaction, whole-record budgets, forged and excluded citations, malformed/oversized outputs, provider identity/envelopes, URL pinning, retry/rate/circuit behavior, cancellation, lease loss, tool scopes and transport budgets, optional receipt fallback, schema parity, and real investigator → authenticated API → PostgreSQL round trips.

- Agent suite: **241 passed, 1 skipped** (live provider opt-in).
- Control Plane full suite: **247 passed**; final targeted integration rerun after the compact audit addition: **19 passed**; final independent receipt contract tests: **12 passed**.
- ML integration compatibility: **21 passed, 3 skipped** (existing optional checks).
- Worker environment/smoke freshness helpers: **4 passed**.
- Ruff targeted import/undefined-name checks and formatting; `git diff --check`.

The slow-provider bridge initially exposed a test-fixture concurrency issue: one shared AsyncSession was used by overlapping heartbeat and read requests. The bridge now serializes those fixture requests, while retaining concurrent heartbeat/provider execution. Production request dependencies use separate sessions.

No `INTRIQO_LLM_OPENAI_API_KEY` or `INTRIQO_LLM_CONFIG` was present and the loopback Ollama `/api/tags` probe was unavailable. No live model generation, downloads or paid API calls were made.

Run agents from `agents/` with `python -m pytest -q`. Run Control Plane with its virtualenv and a disposable PostgreSQL database through its existing test configuration. For an explicit live test, configure a verified model and enroll `test-INVESTIGATION` in that test-only profile, then run from `agents/`:

```sh
INTRIQO_RUN_LIVE_LLM_TESTS=1 python -m pytest tests/integration/test_reasoning_live.py -q
```

The live test requires `INTRIQO_LLM_CONFIG`; hosted models additionally require the dedicated credential and profile opt-in. It may consume paid tokens. Normal CI does not.

## Phase 2 file inventory

The following inventory is relative to the pre-Phase-2 workspace snapshot, so it excludes unrelated earlier-phase work already present in this checkout.

| Change | File |
| --- | --- |
| Modified | `agents/README.md` |
| Created | `agents/config/reasoning.example.json` |
| Modified | `agents/pyproject.toml` |
| Modified | `agents/src/intriqo_agents/control_plane/client.py` |
| Modified | `agents/src/intriqo_agents/investigation/agent.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/main.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/orchestrator.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/session.py` |
| Created | `agents/src/intriqo_agents/reasoning/__init__.py` |
| Created | `agents/src/intriqo_agents/reasoning/config.py` |
| Created | `agents/src/intriqo_agents/reasoning/context.py` |
| Created | `agents/src/intriqo_agents/reasoning/contracts.py` |
| Created | `agents/src/intriqo_agents/reasoning/engine.py` |
| Created | `agents/src/intriqo_agents/reasoning/prompts.py` |
| Created | `agents/src/intriqo_agents/reasoning/providers.py` |
| Created | `agents/src/intriqo_agents/reasoning/runtime.py` |
| Created | `agents/src/intriqo_agents/reasoning/tools.py` |
| Created | `agents/tests/integration/test_reasoning_live.py` |
| Created | `agents/tests/unit/test_reasoning.py` |
| Modified | `contracts/README.md` |
| Created | `contracts/agents/reasoning_output_v1.json` |
| Created | `contracts/agents/reasoning_receipt_v1.json` |
| Modified | `control-plane/pyproject.toml` |
| Modified | `control-plane/src/intriqo/schemas/evidence.py` |
| Created | `control-plane/src/intriqo/schemas/reasoning.py` |
| Created | `control-plane/src/intriqo/schemas/reasoning_receipt_v1.json` |
| Modified | `control-plane/src/intriqo/services/agent_task_service.py` |
| Modified | `control-plane/src/intriqo/services/finding_integrity.py` |
| Modified | `control-plane/tests/integration/test_execution_foundation.py` |
| Created | `control-plane/tests/unit/test_reasoning.py` |
| Created | `docs/phase-2-shared-reasoning.md` |
| Modified | `scripts/run-agent.py` |
