# Evidence integrity and persistence

The public contract remains `contracts/agents/investigation_evidence_v1.json`. `ev:v1:` references identify records; `investigation_evidence.v1` identifies the grounding assessment. Finding provenance now labels its evidence contract as `investigation_evidence.v1` or `legacy_unverified`. No replacement investigator model or new external dependency is introduced.

## Canonical representation

The stable SHA-256 input is the UTF-8 encoding of compact JSON with sorted object keys, `ensure_ascii=False`, `allow_nan=False` and separators `(',', ':')`:

```json
{"attributes":{},"kind":"EVENT","observed_at":null,"source_environment":"CONTROL_PLANE"}
```

Actual attributes/kind/time/source replace the example. The generated reference and top-level collection timestamp are excluded. Within attributes, keys normalizing to `collectedat`, `collectiontimestamp`, `collectiontime`, `collectedtimestamp`, `ingestedat`, `ingestiontimestamp`, `receivedat` or `receivedtimestamp` are recursively excluded. Collection receipts remain serialized for provenance. This preserves the existing v1 digest algorithm; it is not RFC 8785 canonicalization and hashes are not signatures or proof of observation truth.

Bounds remain depth 12, 128 entries per JSON container, 128-character keys, 4,096-character strings, signed 64-bit integers, finite numbers and 64 KiB per canonical value. Findings accept at most 256 evidence records. Strict record fields, enum values, timestamps, reference patterns and content hashes are validated by the Control Plane. Grounding rejects unknown versions/fields, inconsistent counts, missing or duplicate references and unsupported nested fields.

The service packages a copy of the public JSON schema and an independent bounded consumer validator. A test compares schema bytes, and API round-trip tests use the real agent producer/parser for every evidence kind. This avoids importing the agent runtime into the Control Plane or adding a third-party dependency. Any schema evolution must update both the public contract and packaged copy with conformance tests.

## Persistence and compatibility

V1 evidence is stored unchanged in JSONB. Server-derived source/severity/event/incident provenance lives on the finding, not inside the strict record. Create → serialize → POST → JSONB → GET → `EvidenceRecord.from_dict` preserves record equality and digest.

Historical v1 records may contain the four fields the old service added (`source`, `severity`, `event_id`, `incident_id`). GET separates only those known annotations into the additive `evidence_annotations` response field as `{index, fields}` objects. The original stored row remains untouched. The strict parser still rejects unknown record fields; no generic “ignore extras” mode exists. The annotations plus canonical record reconstruct the old representation losslessly.

Legacy unversioned observation dictionaries remain accepted, bounded and checked for cross-scope IDs/references; their existing enrichment is preserved. They are explicitly marked `legacy_unverified` and never promoted to hash-verified v1 merely because the server stores them. They must not be used as independently verified evidence for future automated response.

## Identity collisions and concurrency

Local deduplication merges only matching reference/hash pairs. Different references remain separate even with identical content hashes. Duplicate collection receipts are retained on the deduplication result and in persisted investigator metadata. Same-reference/different-hash records raise `EvidenceIntegrityError`, which retains both complete inputs, and emit a security log with identity and hashes. The investigator fails closed rather than silently dropping the conflict.

The primary event can also appear in incident membership. Its second normalization retains kind EVENT so v1 identity is consistent; a changed second snapshot still conflicts. This narrowly preserves existing investigation behavior without changing the hash algorithm.

The API rejects malformed hashes and within-payload collisions before insertion. Under the existing task row lock, it compares v1 reference/hash maps on accepted-result retries. Identical concurrent submissions yield one finding; conflicting concurrent submissions yield one accepted result and one 409. Existing `(task_id, agent_name)` and partial `(task_id, submitted_by)` uniqueness remain the database concurrency backstop. No global hash uniqueness constraint is appropriate: distinct sources may legitimately report identical content.

Evidence scope is the assigned primary event plus currently linked events in the assigned incident. A reference is authorization metadata only after the server verifies that membership. Hash checks detect content changes; they do not attest arbitrary agent/tool assertions or make mutable incident snapshots immutable. Cross-request snapshot consistency and independently authenticated observation receipts remain future work.
