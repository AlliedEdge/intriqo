# Evidence index and inspection coverage

Audit commit `c488c2979a9677c6d1159c4d176f756d86878bb8`; 2026-12-14. Initial working tree clean. Only audit documentation added.

## Coverage terminology

Trace: execution-path source read and analysed in reports. Inventory: enumerated/classified files, not a claim of every line reviewed. Receipts: parsed saved results; no current test execution. Binary model files were hashed, not loaded. Real environment secrets, running DB contents, live services, remote repositories and external raw traffic were not inspected. No applicable AGENTS.md was found in repository/checked parent guidance.

## Major evidence map

| Finding | Source / symbol / line |
|---|---|
| Engine composition | `engine/tools/engine_main.cpp:583` — `run` |
| Flow aggregation and retirement | `engine/src/flow/flow_table.cpp:38` — `FlowTable::update` |
| Feature export on retirement | `engine/src/pipeline/pipeline_impl.cpp:45` — `export_features / retire` |
| Native v2 formulas | `engine/src/features/flow_feature_record_v2.cpp:17` — `project` |
| Population IAT and reversal | `engine/src/flow/iat.cpp:7` — `FlowIAT::observe` |
| IPv4 parsing / fragment omission | `engine/src/packet/parser.cpp:9` — `IPv4Parser::parse` |
| Scan windows | `engine/src/detection/port_scan_detector.cpp:57` — `PortScanDetector::evaluate` |
| SYN-flood evidence | `engine/src/detection/syn_flood_detector.cpp:138` — `SynFloodDetector::evaluate` |
| Feature drop policy | `engine/src/transport/flow_feature_sink.cpp:232` — `State::enqueue` |
| Rule sink failure stops capture | `engine/src/runtime/engine_impl.cpp:220` — `receive_event` |
| Frozen ML order | `ml/src/intriqo_ml/flow_features_v2.py:31` — `FEATURES_V2` |
| Pinned package admission | `ml/src/intriqo_ml/inference_v2.py:215` — `LockedArtifactLoader.load` |
| Wrong default contract root | `ml/src/intriqo_ml/inference_v2.py:171` — `MLConfig.from_env` |
| Scoring and degrade | `ml/src/intriqo_ml/inference_v2.py:430` — `MLDetector.detect` |
| At-most-once decision ledger | `ml/src/intriqo_ml/ml_worker.py:329` — `DecisionLedger.reserve` |
| ML event shape | `ml/src/intriqo_ml/ml_worker.py:367` — `_event_payload` |
| Reservation before output | `ml/src/intriqo_ml/ml_worker.py:556` — `MLWorker._process` |
| Heuristic attack naming | `ml/src/intriqo_ml/attack_classifier.py:97` — `classify_attack` |
| Three-feature CIC projection | `ml/src/intriqo_ml/datasets/mapping.py:130` — `map_cicids2017_row` |
| CIC day split | `ml/src/intriqo_ml/datasets/config.py:132` — `PreparationConfig._split_plan` |
| Exact-only lab labels | `ml/src/intriqo_ml/native_v2_eval/alignment.py:87` — `align_record` |
| Capture split guards | `ml/src/intriqo_ml/native_v2_eval/splits.py:36` — `validate_splits` |
| Small controlled corpus / test row access | `ml/src/intriqo_ml/models/isolation_forest_v2.py:354` — `verify_corpus` |
| Six-row fitting | `ml/src/intriqo_ml/models/isolation_forest_v2.py:892` — `_fit_phase` |
| Baseline validation threshold | `ml/src/intriqo_ml/models/isolation_forest.py:370` — `_select_threshold_details` |
| No auto ML correlation | `control-plane/src/intriqo/services/correlation_service.py:79` — `correlate_event` |
| Trusted deterministic dispatch | `control-plane/src/intriqo/services/event_service.py:96` — `ingest_event` |
| Event schema validation limits | `control-plane/src/intriqo/schemas/events.py:19` — `SecurityEventCreate` |
| Production identity validation | `control-plane/src/intriqo/auth/dependencies.py:59` — `_extract_user` |
| No executor capabilities | `control-plane/src/intriqo/policy/engine.py:16` — `EXECUTION_CAPABILITIES` |
| Policy fail closed | `control-plane/src/intriqo/policy/engine.py:75` — `evaluate` |
| ML receipt investigation | `agents/src/intriqo_agents/investigation/agent.py:1185` — `_investigate_grounded_ml_anomaly` |
| UI heuristic certainty | `frontend/dashboard/src/features/pages.tsx:701` — `EventDetailPage` |
| Test DB mutation limits | `control-plane/tests/conftest.py:1` — `test fixtures` |

## Actual API method/path and function inventory


### control-plane/src/intriqo/api/v1/agent_tasks.py

Router declaration: `router = APIRouter(prefix="/agent-tasks")`

- `control-plane/src/intriqo/api/v1/agent_tasks.py:80`: `@router.post("", response_model=AgentTaskResponse, status_code=201)`
- `control-plane/src/intriqo/api/v1/agent_tasks.py:99`: `@router.get("", response_model=PaginatedResponse[AgentTaskResponse])`
- `control-plane/src/intriqo/api/v1/agent_tasks.py:133`: `@router.get("/{task_id}", response_model=AgentTaskResponse)`
- `control-plane/src/intriqo/api/v1/agent_tasks.py:156`: `@router.post("/{task_id}/claim", response_model=AgentTaskClaimResponse)`
- `control-plane/src/intriqo/api/v1/agent_tasks.py:189`: `@router.patch("/{task_id}", response_model=AgentTaskResponse)`
- `control-plane/src/intriqo/api/v1/agent_tasks.py:241`: `@router.get('/{task_id}/correlation-context')`
- `control-plane/src/intriqo/api/v1/agent_tasks.py:253`: `@router.get('/{task_id}/response-context')`

### control-plane/src/intriqo/api/v1/audit.py

Router declaration: `router = APIRouter(prefix="/audit")`

- `control-plane/src/intriqo/api/v1/audit.py:33`: `@router.get("", response_model=PaginatedResponse[AuditLogResponse])`

### control-plane/src/intriqo/api/v1/auth.py

Router declaration: `router = APIRouter(prefix="/auth")`

- `control-plane/src/intriqo/api/v1/auth.py:26`: `@router.post("/register", response_model=UserResponse, status_code=201)`
- `control-plane/src/intriqo/api/v1/auth.py:38`: `@router.post("/login", response_model=TokenResponse)`
- `control-plane/src/intriqo/api/v1/auth.py:48`: `@router.get("/verify-email", response_model=MessageResponse)`
- `control-plane/src/intriqo/api/v1/auth.py:59`: `@router.post("/verify-email", response_model=MessageResponse)`
- `control-plane/src/intriqo/api/v1/auth.py:70`: `@router.post("/resend-verification", response_model=MessageResponse, status_code=202)`
- `control-plane/src/intriqo/api/v1/auth.py:85`: `@router.post("/forgot-password", response_model=MessageResponse, status_code=202)`
- `control-plane/src/intriqo/api/v1/auth.py:100`: `@router.post("/reset-password", response_model=MessageResponse)`
- `control-plane/src/intriqo/api/v1/auth.py:111`: `@router.get("/me", response_model=dict)`

### control-plane/src/intriqo/api/v1/events.py

Router declaration: `router = APIRouter(prefix="/events")`

- `control-plane/src/intriqo/api/v1/events.py:60`: `@router.post("", response_model=SecurityEventResponse, status_code=201)`
- `control-plane/src/intriqo/api/v1/events.py:80`: `@router.get("", response_model=PaginatedResponse[SecurityEventResponse])`
- `control-plane/src/intriqo/api/v1/events.py:116`: `@router.get("/{event_id}", response_model=SecurityEventResponse)`

### control-plane/src/intriqo/api/v1/findings.py

Router declaration: `router = APIRouter(prefix="/findings")`

- `control-plane/src/intriqo/api/v1/findings.py:65`: `@router.post("", response_model=FindingResponse, status_code=201)`
- `control-plane/src/intriqo/api/v1/findings.py:119`: `@router.get("", response_model=PaginatedResponse[FindingResponse])`
- `control-plane/src/intriqo/api/v1/findings.py:150`: `@router.get("/{finding_id}", response_model=FindingResponse)`

### control-plane/src/intriqo/api/v1/incidents.py

Router declaration: `router = APIRouter(prefix="/incidents")`

- `control-plane/src/intriqo/api/v1/incidents.py:96`: `@router.post("", response_model=IncidentResponse, status_code=201)`
- `control-plane/src/intriqo/api/v1/incidents.py:107`: `@router.get("", response_model=PaginatedResponse[IncidentResponse])`
- `control-plane/src/intriqo/api/v1/incidents.py:133`: `@router.get("/{incident_id}", response_model=IncidentResponse)`
- `control-plane/src/intriqo/api/v1/incidents.py:170`: `@router.patch("/{incident_id}", response_model=IncidentResponse)`

### control-plane/src/intriqo/api/v1/policies.py

Router declaration: `router = APIRouter(prefix="/policies")`

- `control-plane/src/intriqo/api/v1/policies.py:29`: `@router.post("/versions", status_code=201)`
- `control-plane/src/intriqo/api/v1/policies.py:34`: `@router.post("/activation")`
- `control-plane/src/intriqo/api/v1/policies.py:41`: `@router.get("/active")`
- `control-plane/src/intriqo/api/v1/policies.py:46`: `@router.get("/versions/{version}")`
- `control-plane/src/intriqo/api/v1/policies.py:51`: `@router.post("/evaluations", status_code=201)`
- `control-plane/src/intriqo/api/v1/policies.py:58`: `@router.get("/decisions/{decision_id}")`
- `control-plane/src/intriqo/api/v1/policies.py:64`: `@router.post("/decisions/{decision_id}/validate", status_code=201)`
- `control-plane/src/intriqo/api/v1/policies.py:82`: `@router.post("/decisions/{decision_id}/approval", status_code=201)`
- `control-plane/src/intriqo/api/v1/policies.py:87`: `@router.get("/approvals/{approval_id}")`
- `control-plane/src/intriqo/api/v1/policies.py:92`: `@router.post("/approvals/{approval_id}/review")`
- `control-plane/src/intriqo/api/v1/policies.py:99`: `@router.get("/findings/{finding_id}/decisions")`
- `control-plane/src/intriqo/api/v1/policies.py:112`: `@router.post("/findings/{finding_id}/evaluate", status_code=201)`

### control-plane/src/intriqo/api/v1/workflows.py

Router declaration: `router = APIRouter(prefix="/workflows")`

- `control-plane/src/intriqo/api/v1/workflows.py:24`: `@router.get("")`
- `control-plane/src/intriqo/api/v1/workflows.py:38`: `@router.get("/{workflow_id}")`
- `control-plane/src/intriqo/api/v1/workflows.py:46`: `@router.post("/{workflow_id}/cancel")`

## Dependency declarations


### ml/pyproject.toml

- Line 2: `requires = ["setuptools>=61.0"]`
- Line 7: `version = "0.1.0"`
- Line 9: `requires-python = ">=3.10"`
- Line 11: `"pydantic>=2.0.0",`
- Line 12: `"pyarrow>=14.0.0",`
- Line 13: `"numpy>=1.26.0",`
- Line 14: `"pandas>=2.2.0",`
- Line 15: `"scikit-learn>=1.4.0",`
- Line 16: `"joblib>=1.3.0",`
- Line 17: `"httpx>=0.27.0",`
- Line 18: `"matplotlib>=3.8.0",`
- Line 23: `"pytest>=8.0.0",`
- Line 24: `"jupyter>=1.0.0",`
- Line 25: `"seaborn>=0.13.0",`
- Line 28: `"torch>=2.2.0",`
- Line 29: `"onnx>=1.16.0",`
- Line 30: `"onnxruntime>=1.18.0",`

### ml/requirements-runtime.txt

- Line 35: `scikit-learn==1.9.1`
- Line 36: `numpy>=1.26.0`
- Line 37: `pandas>=2.2.0`
- Line 38: `joblib>=1.3.0`
- Line 39: `httpx>=0.27.0`
- Line 40: `pydantic>=2.0.0`
- Line 41: `pyarrow>=14.0.0`
- Line 42: `matplotlib>=3.8.0`

### control-plane/pyproject.toml

- Line 2: `requires = ["setuptools>=61.0"]`
- Line 7: `version = "0.1.0"`
- Line 10: `requires-python = ">=3.10"`
- Line 12: `"fastapi>=0.110.0",`
- Line 13: `"uvicorn[standard]>=0.29.0",`
- Line 14: `"sqlalchemy[asyncio]>=2.0.0",`
- Line 15: `"alembic>=1.13.0",`
- Line 16: `"pydantic>=2.0.0",`
- Line 17: `"pydantic-settings>=2.0.0",`
- Line 18: `"asyncpg>=0.29.0",`
- Line 19: `"python-jose[cryptography]>=3.3.0",`
- Line 20: `"bcrypt>=4.0.0",`
- Line 21: `"python-multipart>=0.0.9",`
- Line 22: `"psycopg2-binary>=2.9.0",`
- Line 23: `"email-validator>=2.0.0",`
- Line 24: `"httpx>=0.27.0",`
- Line 29: `"pytest>=8.0.0",`
- Line 30: `"pytest-asyncio>=0.23.0",`
- Line 31: `"pytest-cov>=4.0.0",`
- Line 32: `"httpx>=0.27.0",`
- Line 33: `"ruff>=0.4.0",`
- Line 34: `"mypy>=1.9.0",`
- Line 35: `"anyio>=4.0.0",`

### control-plane/requirements-runtime.txt

- Line 18: `alembic==1.20.1`
- Line 19: `annotated-doc==0.0.7`
- Line 20: `annotated-types==0.8.0`
- Line 21: `anyio==4.16.0`
- Line 22: `ast_serialize==0.13.1`
- Line 23: `asyncpg==0.32.0`
- Line 24: `bcrypt==5.1.0`
- Line 25: `certifi==2026.11.20`
- Line 26: `cffi==2.1.1`
- Line 27: `click==8.5.1`
- Line 28: `cryptography==51.0.1`
- Line 29: `dnspython==2.9.2`
- Line 30: `ecdsa==0.19.2`
- Line 31: `email-validator==2.4.0`
- Line 32: `fastapi==0.165.2`
- Line 33: `greenlet==3.5.6`
- Line 34: `h11==0.16.0`
- Line 35: `httpcore==1.0.9`
- Line 36: `httptools==0.9.0`
- Line 37: `httpx==0.29.0`
- Line 38: `idna==3.21`
- Line 39: `librt==0.17.0`
- Line 40: `Mako==1.4.3`
- Line 41: `MarkupSafe==3.0.4`
- Line 43: `mypy-extensions==1.2.0`
- Line 44: `opentelemetry-api==1.46.1`
- Line 45: `packaging==26.4`
- Line 46: `pathspec==1.1.1`
- Line 47: `psycopg2-binary==2.9.13`
- Line 48: `pyasn1==0.6.5`
- Line 49: `pycparser==3.12`
- Line 50: `pydantic==2.14.4`
- Line 51: `pydantic-settings==2.16.4`
- Line 52: `pydantic_core==2.50.5`
- Line 53: `python-dotenv==1.2.4`
- Line 54: `python-jose==3.5.0`
- Line 55: `python-multipart==0.0.34`
- Line 56: `PyYAML==6.0.4`
- Line 57: `rsa==4.9.1`
- Line 58: `six==1.17.0`
- Line 59: `SQLAlchemy==2.1.10`
- Line 60: `starlette==1.10.0`
- Line 61: `typing-inspection==0.4.5`
- Line 62: `typing_extensions==4.16.0`
- Line 63: `uvicorn==0.55.0`
- Line 64: `uvloop==0.23.0`
- Line 65: `watchfiles==1.3.0`
- Line 66: `websockets==17.4`

### agents/pyproject.toml

- Line 2: `requires = ["setuptools>=61.0"]`
- Line 7: `version = "0.2.0"`
- Line 10: `requires-python = ">=3.10"`
- Line 11: `dependencies = ["httpx>=0.27", "pydantic>=2.7,<3"]`
- Line 15: `"pytest>=8.0.0",`
- Line 16: `"pytest-cov>=4.0.0",`
- Line 30: `python_version = "3.10"`

### agents/requirements-runtime.txt

- Line 14: `annotated-types==0.8.0`
- Line 15: `anyio==4.16.0`
- Line 16: `certifi==2026.11.20`
- Line 17: `h11==0.16.0`
- Line 18: `httpcore==1.0.9`
- Line 19: `httpx==0.29.0`
- Line 20: `idna==3.21`
- Line 21: `pydantic==2.14.4`
- Line 22: `pydantic_core==2.50.5`
- Line 23: `typing_extensions==4.16.0`
- Line 24: `typing-inspection==0.4.5`

### frontend/dashboard/package.json

- Line 4: `"version": "0.1.0",`
- Line 16: `"@xyflow/react": "12.12.0",`
- Line 17: `"cobe": "0.6.3",`
- Line 18: `"lucide-react": "^1.50.0",`
- Line 19: `"motion": "11.12.0",`
- Line 20: `"react": "^18.3.1",`
- Line 21: `"react-dom": "^18.3.1",`
- Line 22: `"react-globe.gl": "^2.38.0",`
- Line 23: `"react-icons": "^5.4.0",`
- Line 24: `"react-router-dom": "^6.23.1"`
- Line 27: `"@types/react": "^18.3.3",`
- Line 28: `"@types/react-dom": "^18.3.0",`
- Line 29: `"@typescript-eslint/eslint-plugin": "^7.11.0",`
- Line 30: `"@typescript-eslint/parser": "^7.11.0",`
- Line 31: `"@vitejs/plugin-react": "^4.3.0",`
- Line 32: `"eslint": "^8.57.0",`
- Line 33: `"eslint-plugin-react-hooks": "^4.6.2",`
- Line 34: `"eslint-plugin-react-refresh": "^0.4.7",`
- Line 35: `"typescript": "^5.4.5",`
- Line 36: `"vite": "^5.2.12",`
- Line 37: `"vitest": "^1.6.0"`

## Local model artifact inventory (untracked)

| Path | Bytes | SHA-256 |
|---|---:|---|
| `ml/artifacts/models/cicids2017/isolation-forest-baseline/model.joblib` | 2155869 | `d5fd3fcd8913e7ccd77992de78405916cf98eda0fb34953bc228f94437860bba` |
| `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/model.joblib` | 2155869 | `d5fd3fcd8913e7ccd77992de78405916cf98eda0fb34953bc228f94437860bba` |
| `ml/artifacts/models/controlled-v2/isolation-forest-v2/model.joblib` | 409037 | `69d7df6a027eebcaa64c227c3ab34d8a9fd44d4a0158264e86c3fb93db960cb5` |

## ML evidence files

- `ml/artifacts/feature-analysis/controlled-v2/README.md` (1040 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/alignment_report.json` (279 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/alignment_report.jsonl` (19703 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/capture_failures.json` (1431 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/capture_hashes.json` (4047 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/capture_manifest.json` (66 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/capture_provenance_summary.json` (6878 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/capture_visibility_receipt.json` (12448 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/completed_capture_manifest.json` (13910 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/completed_experiment_manifest.json` (17847 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/completed_split_definition.json` (1536 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/corpus_status.json` (419 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/dataset_manifest.json` (1896 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/experiment_manifest.json` (7907 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/experiment_manifest_pre_capture.json` (7907 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/host_boundary_receipt.json` (3757 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/test-benign-mixed.json` (1218 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/test-port-scan.json` (1235 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/test-syn-flood.json` (1204 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/train-benign-bursty.json` (1236 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/train-benign-dns.json` (1219 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/train-benign-http.json` (1226 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/train-benign-long.json` (1225 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/train-benign-tcp.json` (1221 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/train-benign-udp.json` (1219 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/validation-benign-asymmetric.json` (1279 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/validation-port-scan.json` (1271 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/intents/validation-syn-flood.json` (1240 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/lab_isolation_receipt.json` (158104 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/provenance_report.json` (45786 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/quality_report.json` (34438 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/alignment_report.json` (279 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/alignment_report.jsonl` (19703 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/artifact_hashes.json` (653 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/capture_manifest.json` (13910 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/dataset_manifest.json` (1896 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/experiment_manifest.json` (17847 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/features.csv` (2502 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/metadata.csv` (6462 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/native_features_v2.jsonl` (31135 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/provenance_report.json` (45786 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/quality_report.json` (34438 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-benign-mixed-64af578ae077/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-benign-mixed-64af578ae077/native_features_v2.jsonl` (1300 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-benign-mixed-64af578ae077/replay_report.json` (2368 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-port-scan-e229ac0b5a61/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-port-scan-e229ac0b5a61/native_features_v2.jsonl` (9506 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-port-scan-e229ac0b5a61/replay_report.json` (2344 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-syn-flood-0ac956bce637/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-syn-flood-0ac956bce637/native_features_v2.jsonl` (1207 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-test-syn-flood-0ac956bce637/replay_report.json` (2347 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-bursty-07b771141c04/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-bursty-07b771141c04/native_features_v2.jsonl` (1282 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-bursty-07b771141c04/replay_report.json` (2384 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-dns-166b0e9bc2f1/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-dns-166b0e9bc2f1/native_features_v2.jsonl` (1192 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-dns-166b0e9bc2f1/replay_report.json` (2359 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-http-581a98dc1665/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-http-581a98dc1665/native_features_v2.jsonl` (1298 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-http-581a98dc1665/replay_report.json` (2368 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-long-360a363e63dc/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-long-360a363e63dc/native_features_v2.jsonl` (1293 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-long-360a363e63dc/replay_report.json` (2368 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-tcp-1712bb9bbb76/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-tcp-1712bb9bbb76/native_features_v2.jsonl` (1300 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-tcp-1712bb9bbb76/replay_report.json` (2359 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-udp-708c32a15a10/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-udp-708c32a15a10/native_features_v2.jsonl` (1176 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-train-benign-udp-708c32a15a10/replay_report.json` (2357 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-benign-asymmetric-4ea2ad9baec2/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-benign-asymmetric-4ea2ad9baec2/native_features_v2.jsonl` (1212 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-benign-asymmetric-4ea2ad9baec2/replay_report.json` (2456 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-port-scan-946c553a52d3/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-port-scan-946c553a52d3/native_features_v2.jsonl` (9540 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-port-scan-946c553a52d3/replay_report.json` (2392 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-syn-flood-febd1fb23294/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-syn-flood-febd1fb23294/native_features_v2.jsonl` (1207 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/replay/cap-validation-syn-flood-febd1fb23294/replay_report.json` (2395 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-complete-20261006/split_definition.json` (1536 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/alignment_report.json` (277 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/alignment_report.jsonl` (728 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/artifact_hashes.json` (653 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/dataset_manifest.json` (1866 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/features.csv` (290 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/metadata.csv` (399 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/native_features_v2.jsonl` (1202 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/provenance_report.json` (3916 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/quality_report.json` (5191 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/replay/cap-train-benign-tcp-1712bb9bbb76/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/replay/cap-train-benign-tcp-1712bb9bbb76/native_features_v2.jsonl` (1300 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/run-first-benign/replay/cap-train-benign-tcp-1712bb9bbb76/replay_report.json` (2349 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/scenario_matrix.json` (4156 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/split_definition.json` (283 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/controlled-v2/split_negative_checks.json` (724 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/cse-cic-ids2018/dataset_verification.json` (34423 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/dataset_selection.json` (28783 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/feature_set_v2_analysis.json` (162434 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/iot23/dataset_verification.json` (15266 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/cicids2017_reconstruction_status.json` (17631 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/controlled-pcap-prototype/dataset_manifest.json` (1311 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/controlled-pcap-prototype/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/controlled-pcap-prototype/features.csv` (578 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/controlled-pcap-prototype/metadata.csv` (710 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/controlled-pcap-prototype/native_features_v2.jsonl` (5873 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/native_v2_implementation_status.json` (12654 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/verified-prototype/dataset_manifest.json` (1311 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/verified-prototype/events.jsonl` (0 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/verified-prototype/features.csv` (578 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/verified-prototype/metadata.csv` (710 bytes; inventory/selected receipt inspection)
- `ml/artifacts/feature-analysis/v2/verified-prototype/native_features_v2.jsonl` (5873 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/evaluation_manifest.json` (13352 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/feature_schema.json` (327 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/fit_manifest.json` (1735 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/model_metadata.json` (3290 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/score_statistics.json` (6929 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/test_metrics.json` (11961 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/threshold.json` (1340 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/validation_metrics.json` (3349 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline/validation_threshold_candidates.csv` (5382891 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/evaluation_manifest.json` (13352 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/feature_schema.json` (327 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/fit_manifest.json` (1734 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/model_metadata.json` (3290 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/score_statistics.json` (6929 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/test_metrics.json` (11961 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/threshold.json` (1340 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/validation_metrics.json` (3349 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-baseline-reproduction/validation_threshold_candidates.csv` (5382891 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/cicids2017/isolation-forest-v2/experiment_status.json` (2311 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/artifact_manifest.json` (6866 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/evaluation_manifest.json` (7307 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/experiment_lock.json` (1714 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/feature_schema.json` (646 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/fit_manifest.json` (6270 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/fit_score_statistics.json` (7338 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/model_metadata.json` (5455 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/test_attack_family_metrics.json` (396 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/test_metrics.json` (3271 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/test_predictions.jsonl` (3858 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/test_scenario_metrics.json` (4701 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/threshold.json` (1717 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/training_manifest.json` (5905 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/validation_manifest.json` (8312 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/validation_metrics.json` (3657 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/validation_operating_points.json` (7394 bytes; inventory/selected receipt inspection)
- `ml/artifacts/models/controlled-v2/isolation-forest-v2/validation_threshold_candidates.csv` (491 bytes; inventory/selected receipt inspection)

## Tracked repository survey inventory

All paths below were enumerated. Source review concentrated on runtime, ML, feature, policy and integration paths cited above. Test/config/doc files were surveyed by declarations, assertions, configuration or saved output; enumeration is not an assertion that every line or media asset was manually inspected.


### (root) (14 tracked files)

- `.dockerignore`
- `.editorconfig`
- `.env.example`
- `.gitattributes`
- `.gitignore`
- `CHANGELOG.md`
- `CMakeLists.txt`
- `CONTRIBUTING.md`
- `IMPLEMENTATION_STATUS.md`
- `LICENSE`
- `Makefile`
- `README.md`
- `SECURITY.md`
- `docker-compose.yml`

### .devcontainer (1 tracked files)

- `.devcontainer/devcontainer.json`

### .github (6 tracked files)

- `.github/pull_request_template.md`
- `.github/workflows/ci.yml`
- `.github/workflows/cpp.yml`
- `.github/workflows/frontend.yml`
- `.github/workflows/python.yml`
- `.github/workflows/security.yml`

### agents (89 tracked files)

- `agents/README.md`
- `agents/config/reasoning.example.json`
- `agents/pyproject.toml`
- `agents/requirements-runtime.txt`
- `agents/src/intriqo_agents/__init__.py`
- `agents/src/intriqo_agents/contracts/__init__.py`
- `agents/src/intriqo_agents/contracts/execution.py`
- `agents/src/intriqo_agents/contracts/security_event.py`
- `agents/src/intriqo_agents/control_plane/__init__.py`
- `agents/src/intriqo_agents/control_plane/client.py`
- `agents/src/intriqo_agents/core/__init__.py`
- `agents/src/intriqo_agents/core/agent.py`
- `agents/src/intriqo_agents/correlation/.gitkeep`
- `agents/src/intriqo_agents/correlation/__init__.py`
- `agents/src/intriqo_agents/correlation/agent.py`
- `agents/src/intriqo_agents/correlation/analysis.py`
- `agents/src/intriqo_agents/correlation/contracts.py`
- `agents/src/intriqo_agents/correlation/runtime.py`
- `agents/src/intriqo_agents/correlation/tools.py`
- `agents/src/intriqo_agents/investigation/__init__.py`
- `agents/src/intriqo_agents/investigation/agent.py`
- `agents/src/intriqo_agents/investigation/evidence.py`
- `agents/src/intriqo_agents/llm/.gitkeep`
- `agents/src/intriqo_agents/memory/.gitkeep`
- `agents/src/intriqo_agents/orchestrator/__init__.py`
- `agents/src/intriqo_agents/orchestrator/adapters.py`
- `agents/src/intriqo_agents/orchestrator/credential_reload.py`
- `agents/src/intriqo_agents/orchestrator/lease.py`
- `agents/src/intriqo_agents/orchestrator/lifecycle.py`
- `agents/src/intriqo_agents/orchestrator/main.py`
- `agents/src/intriqo_agents/orchestrator/orchestrator.py`
- `agents/src/intriqo_agents/orchestrator/registry.py`
- `agents/src/intriqo_agents/orchestrator/session.py`
- `agents/src/intriqo_agents/policies/.gitkeep`
- `agents/src/intriqo_agents/reasoning/__init__.py`
- `agents/src/intriqo_agents/reasoning/config.py`
- `agents/src/intriqo_agents/reasoning/context.py`
- `agents/src/intriqo_agents/reasoning/contracts.py`
- `agents/src/intriqo_agents/reasoning/engine.py`
- `agents/src/intriqo_agents/reasoning/prompts.py`
- `agents/src/intriqo_agents/reasoning/providers.py`
- `agents/src/intriqo_agents/reasoning/runtime.py`
- `agents/src/intriqo_agents/reasoning/tools.py`
- `agents/src/intriqo_agents/response/.gitkeep`
- `agents/src/intriqo_agents/response/__init__.py`
- `agents/src/intriqo_agents/response/agent.py`
- `agents/src/intriqo_agents/response/contracts.py`
- `agents/src/intriqo_agents/response/rules.py`
- `agents/src/intriqo_agents/response/validation.py`
- `agents/src/intriqo_agents/state/__init__.py`
- `agents/src/intriqo_agents/state/evidence.py`
- `agents/src/intriqo_agents/state/result.py`
- `agents/src/intriqo_agents/state/task.py`
- `agents/src/intriqo_agents/threat_intel/__init__.py`
- `agents/src/intriqo_agents/threat_intel/agent.py`
- `agents/src/intriqo_agents/threat_intel/analysis.py`
- `agents/src/intriqo_agents/threat_intel/contracts.py`
- `agents/src/intriqo_agents/threat_intel/indicators.py`
- `agents/src/intriqo_agents/threat_intel/runtime.py`
- `agents/src/intriqo_agents/threat_intel/sources.py`
- `agents/src/intriqo_agents/threat_intel/tools.py`
- `agents/src/intriqo_agents/threat_intelligence/.gitkeep`
- `agents/src/intriqo_agents/tools/__init__.py`
- `agents/src/intriqo_agents/tools/base.py`
- `agents/src/intriqo_agents/tools/control_plane.py`
- `agents/src/intriqo_agents/tools/engine_event_adapter.py`
- `agents/src/intriqo_agents/tools/mock_tools.py`
- `agents/src/intriqo_agents/workflows/.gitkeep`
- `agents/tests/__init__.py`
- `agents/tests/integration/__init__.py`
- `agents/tests/integration/test_reasoning_live.py`
- `agents/tests/scenarios/.gitkeep`
- `agents/tests/unit/__init__.py`
- `agents/tests/unit/fixtures.py`
- `agents/tests/unit/test_contracts.py`
- `agents/tests/unit/test_control_plane_client.py`
- `agents/tests/unit/test_correlation.py`
- `agents/tests/unit/test_engine_event_adapter.py`
- `agents/tests/unit/test_evidence.py`
- `agents/tests/unit/test_evidence_integrity.py`
- `agents/tests/unit/test_execution_foundation.py`
- `agents/tests/unit/test_investigation_agent.py`
- `agents/tests/unit/test_main.py`
- `agents/tests/unit/test_models.py`
- `agents/tests/unit/test_orchestrator.py`
- `agents/tests/unit/test_reasoning.py`
- `agents/tests/unit/test_response.py`
- `agents/tests/unit/test_threat_intelligence.py`
- `agents/tests/unit/test_tools.py`

### assets (2 tracked files)

- `assets/branding/favicon.svg`
- `assets/branding/intriqo-logo.svg`

### benchmarks (4 tracked files)

- `benchmarks/agents/.gitkeep`
- `benchmarks/detection/.gitkeep`
- `benchmarks/end-to-end/.gitkeep`
- `benchmarks/engine/.gitkeep`

### contracts (22 tracked files)

- `contracts/README.md`
- `contracts/actions/action_request_v1.json`
- `contracts/actions/action_request_v2.json`
- `contracts/actions/policy_decision_v1.json`
- `contracts/actions/policy_decision_v2.json`
- `contracts/actions/security_policy_v1.json`
- `contracts/agents/agent_execution_v1.json`
- `contracts/agents/agent_result_v1.json`
- `contracts/agents/agent_task_v1.json`
- `contracts/agents/correlation_finding_v1.json`
- `contracts/agents/correlation_graph_v1.json`
- `contracts/agents/investigation_evidence_v1.json`
- `contracts/agents/reasoning_output_v1.json`
- `contracts/agents/reasoning_receipt_v1.json`
- `contracts/agents/response_finding_v1.json`
- `contracts/agents/response_reasoning_output_v1.json`
- `contracts/agents/response_report_v1.json`
- `contracts/agents/threat_intelligence_evidence_v1.json`
- `contracts/agents/threat_intelligence_report_v1.json`
- `contracts/events/security_event_v1.json`
- `contracts/features/flow_features_v1.json`
- `contracts/features/flow_features_v2.json`

### control-plane (153 tracked files)

- `control-plane/README.md`
- `control-plane/alembic.ini`
- `control-plane/alembic/README`
- `control-plane/alembic/env.py`
- `control-plane/alembic/script.py.mako`
- `control-plane/alembic/versions/0001_initial_schema.py`
- `control-plane/alembic/versions/0002_account_email_auth.py`
- `control-plane/alembic/versions/0003_user_full_name.py`
- `control-plane/alembic/versions/0004_auth_token_one_active_per_user.py`
- `control-plane/alembic/versions/0005_soc_workflow_traceability.py`
- `control-plane/alembic/versions/0006_agent_task_claims.py`
- `control-plane/alembic/versions/0007_claim_tokens_and_finding_submitter_uniqueness.py`
- `control-plane/alembic/versions/0008_audit_append_only.py`
- `control-plane/alembic/versions/0009_security_policy.py`
- `control-plane/alembic/versions/0010_automatic_workflow.py`
- `control-plane/alembic/versions/0011_identity_revocation.py`
- `control-plane/config/security-policy.example.json`
- `control-plane/docs/auth-rbac.md`
- `control-plane/pyproject.toml`
- `control-plane/requirements-lock.txt`
- `control-plane/requirements-runtime.txt`
- `control-plane/run_tests.sh`
- `control-plane/src/intriqo/__init__.py`
- `control-plane/src/intriqo/api/__init__.py`
- `control-plane/src/intriqo/api/admission.py`
- `control-plane/src/intriqo/api/app.py`
- `control-plane/src/intriqo/api/readiness.py`
- `control-plane/src/intriqo/api/v1/__init__.py`
- `control-plane/src/intriqo/api/v1/agent_tasks.py`
- `control-plane/src/intriqo/api/v1/audit.py`
- `control-plane/src/intriqo/api/v1/auth.py`
- `control-plane/src/intriqo/api/v1/events.py`
- `control-plane/src/intriqo/api/v1/findings.py`
- `control-plane/src/intriqo/api/v1/incidents.py`
- `control-plane/src/intriqo/api/v1/policies.py`
- `control-plane/src/intriqo/api/v1/router.py`
- `control-plane/src/intriqo/api/v1/workflows.py`
- `control-plane/src/intriqo/auth/__init__.py`
- `control-plane/src/intriqo/auth/agent_scope.py`
- `control-plane/src/intriqo/auth/dependencies.py`
- `control-plane/src/intriqo/auth/email.py`
- `control-plane/src/intriqo/auth/passwords.py`
- `control-plane/src/intriqo/auth/rate_limit.py`
- `control-plane/src/intriqo/auth/service.py`
- `control-plane/src/intriqo/auth/tokens.py`
- `control-plane/src/intriqo/config/__init__.py`
- `control-plane/src/intriqo/database/__init__.py`
- `control-plane/src/intriqo/db/__init__.py`
- `control-plane/src/intriqo/db/base.py`
- `control-plane/src/intriqo/db/models/__init__.py`
- `control-plane/src/intriqo/db/models/agent_task.py`
- `control-plane/src/intriqo/db/models/audit_log.py`
- `control-plane/src/intriqo/db/models/auth_token.py`
- `control-plane/src/intriqo/db/models/finding.py`
- `control-plane/src/intriqo/db/models/incident.py`
- `control-plane/src/intriqo/db/models/policy.py`
- `control-plane/src/intriqo/db/models/security_event.py`
- `control-plane/src/intriqo/db/models/user.py`
- `control-plane/src/intriqo/db/models/workflow.py`
- `control-plane/src/intriqo/db/session.py`
- `control-plane/src/intriqo/domains/__init__.py`
- `control-plane/src/intriqo/domains/incident.py`
- `control-plane/src/intriqo/engine_client/__init__.py`
- `control-plane/src/intriqo/engine_client/adapter.py`
- `control-plane/src/intriqo/messaging/__init__.py`
- `control-plane/src/intriqo/observability/__init__.py`
- `control-plane/src/intriqo/policy/__init__.py`
- `control-plane/src/intriqo/policy/contracts.py`
- `control-plane/src/intriqo/policy/engine.py`
- `control-plane/src/intriqo/policy/policy_engine.py`
- `control-plane/src/intriqo/repositories/__init__.py`
- `control-plane/src/intriqo/repositories/agent_tasks.py`
- `control-plane/src/intriqo/repositories/audit_logs.py`
- `control-plane/src/intriqo/repositories/auth_tokens.py`
- `control-plane/src/intriqo/repositories/events.py`
- `control-plane/src/intriqo/repositories/findings.py`
- `control-plane/src/intriqo/repositories/incidents.py`
- `control-plane/src/intriqo/repositories/users.py`
- `control-plane/src/intriqo/schemas/__init__.py`
- `control-plane/src/intriqo/schemas/action_request_v2.json`
- `control-plane/src/intriqo/schemas/agent_tasks.py`
- `control-plane/src/intriqo/schemas/audit.py`
- `control-plane/src/intriqo/schemas/auth.py`
- `control-plane/src/intriqo/schemas/common.py`
- `control-plane/src/intriqo/schemas/correlation.py`
- `control-plane/src/intriqo/schemas/correlation_finding_v1.json`
- `control-plane/src/intriqo/schemas/correlation_graph_v1.json`
- `control-plane/src/intriqo/schemas/events.py`
- `control-plane/src/intriqo/schemas/evidence.py`
- `control-plane/src/intriqo/schemas/evidence_v1.json`
- `control-plane/src/intriqo/schemas/execution.py`
- `control-plane/src/intriqo/schemas/findings.py`
- `control-plane/src/intriqo/schemas/incidents.py`
- `control-plane/src/intriqo/schemas/reasoning.py`
- `control-plane/src/intriqo/schemas/reasoning_receipt_v1.json`
- `control-plane/src/intriqo/schemas/response.py`
- `control-plane/src/intriqo/schemas/response_finding_v1.json`
- `control-plane/src/intriqo/schemas/response_report_v1.json`
- `control-plane/src/intriqo/schemas/response_rules.py`
- `control-plane/src/intriqo/schemas/threat_intelligence.py`
- `control-plane/src/intriqo/schemas/threat_intelligence_evidence_v1.json`
- `control-plane/src/intriqo/schemas/threat_intelligence_report_v1.json`
- `control-plane/src/intriqo/services/__init__.py`
- `control-plane/src/intriqo/services/agent_task_service.py`
- `control-plane/src/intriqo/services/audit_service.py`
- `control-plane/src/intriqo/services/correlation_context.py`
- `control-plane/src/intriqo/services/correlation_service.py`
- `control-plane/src/intriqo/services/event_service.py`
- `control-plane/src/intriqo/services/finding_integrity.py`
- `control-plane/src/intriqo/services/incident_service.py`
- `control-plane/src/intriqo/services/policy_service.py`
- `control-plane/src/intriqo/services/response_context.py`
- `control-plane/src/intriqo/services/workflow_service.py`
- `control-plane/tests/__init__.py`
- `control-plane/tests/conftest.py`
- `control-plane/tests/contract/.gitkeep`
- `control-plane/tests/integration/__init__.py`
- `control-plane/tests/integration/test_account_recovery_api.py`
- `control-plane/tests/integration/test_agent_task_claims.py`
- `control-plane/tests/integration/test_agent_tasks.py`
- `control-plane/tests/integration/test_audit.py`
- `control-plane/tests/integration/test_auth_api.py`
- `control-plane/tests/integration/test_automatic_workflow.py`
- `control-plane/tests/integration/test_correlation.py`
- `control-plane/tests/integration/test_events.py`
- `control-plane/tests/integration/test_execution_foundation.py`
- `control-plane/tests/integration/test_findings.py`
- `control-plane/tests/integration/test_health.py`
- `control-plane/tests/integration/test_identity_migration.py`
- `control-plane/tests/integration/test_incidents.py`
- `control-plane/tests/integration/test_packet_lifecycle.py`
- `control-plane/tests/integration/test_policy.py`
- `control-plane/tests/integration/test_policy_migration.py`
- `control-plane/tests/integration/test_production_security.py`
- `control-plane/tests/integration/test_rbac.py`
- `control-plane/tests/integration/test_response.py`
- `control-plane/tests/integration/test_security_hardening.py`
- `control-plane/tests/integration/test_security_migration.py`
- `control-plane/tests/integration/test_soc_workflow.py`
- `control-plane/tests/integration/test_system_workflow.py`
- `control-plane/tests/integration/test_threat_intelligence.py`
- `control-plane/tests/integration/test_workflow_migration.py`
- `control-plane/tests/security/__init__.py`
- `control-plane/tests/security/test_privilege_escalation.py`
- `control-plane/tests/unit/__init__.py`
- `control-plane/tests/unit/test_auth.py`
- `control-plane/tests/unit/test_db_transport.py`
- `control-plane/tests/unit/test_policy_engine.py`
- `control-plane/tests/unit/test_production_startup.py`
- `control-plane/tests/unit/test_reasoning.py`
- `control-plane/tests/unit/test_renewal_security.py`
- `control-plane/tests/unit/test_schemas.py`
- `control-plane/tests/unit/test_spool_delivery.py`

### datasets (2 tracked files)

- `datasets/.gitkeep`
- `datasets/README.md`

### docs (157 tracked files)

- `docs/adr/001-modular-monorepo.md`
- `docs/adr/002-cpp-ids-engine.md`
- `docs/adr/003-python-control-plane.md`
- `docs/adr/004-python-agent-platform.md`
- `docs/adr/005-explicit-contracts.md`
- `docs/adr/006-deferred-distributed-infrastructure.md`
- `docs/agents/communication.md`
- `docs/agents/correlation-agent.md`
- `docs/agents/investigation-agent.md`
- `docs/agents/orchestrator.md`
- `docs/agents/overview.md`
- `docs/agents/response-agent.md`
- `docs/agents/threat-intelligence-agent.md`
- `docs/agents/tools.md`
- `docs/api/openapi.yaml`
- `docs/architecture/component-diagram.md`
- `docs/architecture/data-flow.md`
- `docs/architecture/deployment-architecture.md`
- `docs/architecture/scalability.md`
- `docs/architecture/system-architecture.md`
- `docs/archive/java-build/build.gradle`
- `docs/archive/java-build/gradle.properties`
- `docs/archive/java-build/settings.gradle`
- `docs/archive/java-dockerfiles/Dockerfile.backend`
- `docs/archive/java-dockerfiles/Dockerfile.detection`
- `docs/archive/phase3-java-integration/phase3-integration.md`
- `docs/archive/phase3-java-integration/phase3_emit_contract.sh`
- `docs/cicids2017-pcap-reconstruction.md`
- `docs/demo-lab.md`
- `docs/demo-runbook.md`
- `docs/deployment/dell-installation-runbook.md`
- `docs/engine/capture-hardening-validation.md`
- `docs/engine/flow-feature-contract.md`
- `docs/engine/flow-feature-validation.md`
- `docs/engine/ids-engine.md`
- `docs/engine/runtime-validation.md`
- `docs/evaluation/phase7-performance.json`
- `docs/evaluation/phase8/dashboard-response.png`
- `docs/evaluation/phase8/measurements.json`
- `docs/evaluation/phase81/agents.txt`
- `docs/evaluation/phase81/automatic-normal.json`
- `docs/evaluation/phase81/automatic-restart.json`
- `docs/evaluation/phase81/control-plane-final.txt`
- `docs/evaluation/phase81/cpp.txt`
- `docs/evaluation/phase81/focused-final.txt`
- `docs/evaluation/phase81/helpers.txt`
- `docs/evaluation/phase82/agents.txt`
- `docs/evaluation/phase82/cpp.txt`
- `docs/evaluation/phase82/dashboard.txt`
- `docs/evaluation/phase82/focused.txt`
- `docs/evaluation/phase82/full_suite.txt`
- `docs/evaluation/phase82/helpers.txt`
- `docs/evaluation/phase82/lint.txt`
- `docs/evaluation/phase82/production-restart.json`
- `docs/evaluation/phase82/production.json`
- `docs/evaluation/phase82/startup.txt`
- `docs/evaluation/phase82/tls.json`
- `docs/evaluation/phase821/acceptance_results.json`
- `docs/evaluation/phase821/acceptance_run.txt`
- `docs/evaluation/phase821/agents_run.txt`
- `docs/evaluation/phase821/dashboard_tests.txt`
- `docs/evaluation/phase821/dashboard_typecheck.txt`
- `docs/evaluation/phase821/full_suite.txt`
- `docs/evaluation/phase821/full_suite_junit.xml`
- `docs/evaluation/phase821/full_suite_meta.txt`
- `docs/evaluation/phase821/helpers_run.txt`
- `docs/evaluation/phase821/pip_freeze.txt`
- `docs/evaluation/phase821/pip_list.txt`
- `docs/evaluation/phase821/security_suite.txt`
- `docs/evaluation/phase821/security_suite_junit.xml`
- `docs/evaluation/phase821/security_suite_meta.txt`
- `docs/evaluation/phase821/suites_meta.txt`
- `docs/evaluation/phase821/tls_results.json`
- `docs/evaluation/phase821/tls_run.txt`
- `docs/evaluation/phase83/acceptance_out.txt`
- `docs/evaluation/phase83/acceptance_results.json`
- `docs/evaluation/phase83/agents_junit.xml`
- `docs/evaluation/phase83/agents_suite.txt`
- `docs/evaluation/phase83/dashboard_tests.txt`
- `docs/evaluation/phase83/dashboard_typecheck.txt`
- `docs/evaluation/phase83/engine_build_record.txt`
- `docs/evaluation/phase83/full_suite.txt`
- `docs/evaluation/phase83/full_suite_junit.xml`
- `docs/evaluation/phase83/preflight_report.txt`
- `docs/evaluation/phase83/suite_meta.txt`
- `docs/evaluation/phase83/tls_run.txt`
- `docs/evaluation/phase84/acceptance_results.json`
- `docs/evaluation/phase84/acceptance_summary.json`
- `docs/evaluation/phase84/agents_junit.xml`
- `docs/evaluation/phase84/agents_suite.txt`
- `docs/evaluation/phase84/dashboard_tests.txt`
- `docs/evaluation/phase84/dashboard_typecheck.txt`
- `docs/evaluation/phase84/full_suite.txt`
- `docs/evaluation/phase84/full_suite_junit.xml`
- `docs/evaluation/phase84/renewal_log.txt`
- `docs/evaluation/phase84/spool_log.txt`
- `docs/evaluation/phase84/suite_meta.txt`
- `docs/evaluation/phase84/tls_run.txt`
- `docs/evaluation/phase85/full_suite_junit.xml`
- `docs/evaluation/phase85/suite_meta.txt`
- `docs/evaluation/phase86a/junit-agents-unit-86b.xml`
- `docs/evaluation/phase86a/junit-agents-unit-rc4.xml`
- `docs/evaluation/phase86a/junit-agents-unit-rc5.xml`
- `docs/evaluation/phase86a/junit-agents-unit.xml`
- `docs/evaluation/phase86a/junit-cp-integration-rc4.xml`
- `docs/evaluation/phase86a/junit-cp-integration-rc5.xml`
- `docs/evaluation/phase86a/junit-cp-integration.xml`
- `docs/evaluation/phase86a/junit-cp-unit-86b.xml`
- `docs/evaluation/phase86a/junit-cp-unit-rc4.xml`
- `docs/evaluation/phase86a/junit-cp-unit-rc5.xml`
- `docs/evaluation/phase86a/junit-cp-unit.xml`
- `docs/evaluation/phase86a/junit-frontend.xml`
- `docs/lab/security-lab.md`
- `docs/local-development.md`
- `docs/ml-controlled-evaluation.md`
- `docs/ml-dataset-pipeline.md`
- `docs/ml-dataset-selection.md`
- `docs/ml-feature-set-v2-analysis.md`
- `docs/ml-feature-set-v2.md`
- `docs/ml-inference-integration.md`
- `docs/ml-isolation-forest-baseline.md`
- `docs/ml-isolation-forest-v2.md`
- `docs/performance/benchmarks.md`
- `docs/performance/latency-analysis.md`
- `docs/performance/load-testing.md`
- `docs/phase-0-codebase-intelligence-audit.md`
- `docs/phase-0.5-security-hardening-report.md`
- `docs/phase-1-agentic-foundation.md`
- `docs/phase-2-shared-reasoning.md`
- `docs/phase-3-threat-intelligence.md`
- `docs/phase-4-correlation.md`
- `docs/phase-5-response.md`
- `docs/phase-6-policy-engine.md`
- `docs/phase-7-system-validation.md`
- `docs/phase-8.0-deployment-readiness-audit.md`
- `docs/phase-8.1-automatic-workflow.md`
- `docs/phase-8.2-production-security-hardening.md`
- `docs/phase-8.2.1-final-verification.md`
- `docs/phase-8.3-deployment-packaging.md`
- `docs/phase-8.4-operational-reliability.md`
- `docs/phase-8.5-live-dashboard-and-release.md`
- `docs/phase-8.6A-target-deployment-qualification.md`
- `docs/phase-8.6B-installer-correction.md`
- `docs/phase-8.6B-rc5-release-acceptance.md`
- `docs/phase-8.6B-reconciliation.md`
- `docs/repository-hygiene.md`
- `docs/research/methodology.md`
- `docs/review-2-requirements-matrix.md`
- `docs/runtime-recovery.md`
- `docs/security/attack-models.md`
- `docs/security/authentication.md`
- `docs/security/authorization.md`
- `docs/security/evidence-integrity.md`
- `docs/security/human-supervision.md`
- `docs/security/policy-boundary.md`
- `docs/security/threat-model.md`
- `docs/soc-workflow.md`

### engine (81 tracked files)

- `engine/CMakeLists.txt`
- `engine/cmake/IntriqoHelpers.cmake`
- `engine/include/intriqo/anomaly/anomaly_detector.hpp`
- `engine/include/intriqo/capture/capture.hpp`
- `engine/include/intriqo/common/types.hpp`
- `engine/include/intriqo/detection/detector.hpp`
- `engine/include/intriqo/detection/detector_registry.hpp`
- `engine/include/intriqo/detection/port_scan_detector.hpp`
- `engine/include/intriqo/detection/syn_flood_detector.hpp`
- `engine/include/intriqo/events/security_event.hpp`
- `engine/include/intriqo/features/features.hpp`
- `engine/include/intriqo/features/flow_feature_record.hpp`
- `engine/include/intriqo/features/flow_feature_record_v2.hpp`
- `engine/include/intriqo/flow/flow.hpp`
- `engine/include/intriqo/flow/iat.hpp`
- `engine/include/intriqo/metrics/metrics.hpp`
- `engine/include/intriqo/packet/packet.hpp`
- `engine/include/intriqo/pipeline/pipeline.hpp`
- `engine/include/intriqo/pipeline/pipeline_impl.hpp`
- `engine/include/intriqo/protocol/protocol_parser.hpp`
- `engine/include/intriqo/rules/rule.hpp`
- `engine/include/intriqo/runtime/engine.hpp`
- `engine/include/intriqo/runtime/engine_impl.hpp`
- `engine/include/intriqo/transport/event_sink.hpp`
- `engine/include/intriqo/transport/flow_feature_sink.hpp`
- `engine/include/intriqo/transport/queued_event_sink.hpp`
- `engine/src/capture/capture_internal.hpp`
- `engine/src/capture/live_source.cpp`
- `engine/src/capture/pcap_source.cpp`
- `engine/src/capture/synthetic_source.cpp`
- `engine/src/common/types.cpp`
- `engine/src/detection/detector_registry.cpp`
- `engine/src/detection/port_scan_detector.cpp`
- `engine/src/detection/syn_flood_detector.cpp`
- `engine/src/engine_stub.cpp`
- `engine/src/events/security_event.cpp`
- `engine/src/features/extractor.cpp`
- `engine/src/features/flow_feature_record.cpp`
- `engine/src/features/flow_feature_record_v2.cpp`
- `engine/src/flow/flow_table.cpp`
- `engine/src/flow/iat.cpp`
- `engine/src/packet/parser.cpp`
- `engine/src/pipeline/pipeline_impl.cpp`
- `engine/src/runtime/engine_impl.cpp`
- `engine/src/transport/event_sink.cpp`
- `engine/src/transport/flow_feature_sink.cpp`
- `engine/src/transport/queued_event_sink.cpp`
- `engine/tests/CMakeLists.txt`
- `engine/tests/fixtures/.gitkeep`
- `engine/tests/fixtures/flow_feature_fixture.py`
- `engine/tests/fixtures/syn_flood_fixture.py`
- `engine/tests/integration/CMakeLists.txt`
- `engine/tests/integration/runtime_fixture.hpp`
- `engine/tests/integration/test_capture.cpp`
- `engine/tests/integration/test_flow_feature_lifecycle.cpp`
- `engine/tests/integration/test_flow_feature_pipeline.cpp`
- `engine/tests/integration/test_flow_feature_sink.cpp`
- `engine/tests/integration/test_hardening.cpp`
- `engine/tests/integration/test_pipeline.cpp`
- `engine/tests/integration/test_queued_delivery.cpp`
- `engine/tests/integration/test_runtime.cpp`
- `engine/tests/test_cli.py`
- `engine/tests/unit/CMakeLists.txt`
- `engine/tests/unit/test_detection.cpp`
- `engine/tests/unit/test_features.cpp`
- `engine/tests/unit/test_flow.cpp`
- `engine/tests/unit/test_flow_feature_record.cpp`
- `engine/tests/unit/test_flow_feature_record_v2.cpp`
- `engine/tests/unit/test_packet.cpp`
- `engine/tests/unit/test_parser.cpp`
- `engine/tests/unit/test_security_event.cpp`
- `engine/tests/unit/test_syn_flood_detector.cpp`
- `engine/tests/unit/test_transport.cpp`
- `engine/tests/unit/test_types.cpp`
- `engine/tools/.gitkeep`
- `engine/tools/benchmark_pipeline.cpp`
- `engine/tools/benchmark_runtime.cpp`
- `engine/tools/engine_main.cpp`
- `engine/tools/port_scan_demo.cpp`
- `engine/tools/runtime_reporting.hpp`
- `engine/tools/state_soak.cpp`

### frontend (74 tracked files)

- `frontend/dashboard/.eslintrc.cjs`
- `frontend/dashboard/index.html`
- `frontend/dashboard/package-lock.json`
- `frontend/dashboard/package.json`
- `frontend/dashboard/public/favicon.svg`
- `frontend/dashboard/src/api/auth.test.ts`
- `frontend/dashboard/src/api/client.test.ts`
- `frontend/dashboard/src/api/client.ts`
- `frontend/dashboard/src/api/index.ts`
- `frontend/dashboard/src/api/workflow.test.ts`
- `frontend/dashboard/src/app/App.tsx`
- `frontend/dashboard/src/app/providers/.gitkeep`
- `frontend/dashboard/src/app/providers/AuthProvider.tsx`
- `frontend/dashboard/src/app/providers/ThemeProvider.tsx`
- `frontend/dashboard/src/app/router/.gitkeep`
- `frontend/dashboard/src/app/store/.gitkeep`
- `frontend/dashboard/src/components/ConstellationGrid.tsx`
- `frontend/dashboard/src/components/GridPulse.tsx`
- `frontend/dashboard/src/components/ParticleDrift.tsx`
- `frontend/dashboard/src/components/PelicanNetworkScene.css`
- `frontend/dashboard/src/components/PelicanNetworkScene.tsx`
- `frontend/dashboard/src/components/SignalGlobe.tsx`
- `frontend/dashboard/src/components/ThemeToggle.tsx`
- `frontend/dashboard/src/components/cards/.gitkeep`
- `frontend/dashboard/src/components/charts/.gitkeep`
- `frontend/dashboard/src/components/globe.tsx`
- `frontend/dashboard/src/components/layout/.gitkeep`
- `frontend/dashboard/src/components/layout/AuthConsole.tsx`
- `frontend/dashboard/src/components/layout/BeamWordmarkFooter.tsx`
- `frontend/dashboard/src/components/layout/auth-console.css`
- `frontend/dashboard/src/components/tables/.gitkeep`
- `frontend/dashboard/src/components/ui.tsx`
- `frontend/dashboard/src/features/SpecialistWorkflow.test.tsx`
- `frontend/dashboard/src/features/SpecialistWorkflow.tsx`
- `frontend/dashboard/src/features/agents/.gitkeep`
- `frontend/dashboard/src/features/approvals/.gitkeep`
- `frontend/dashboard/src/features/audit/.gitkeep`
- `frontend/dashboard/src/features/auth.test.ts`
- `frontend/dashboard/src/features/auth.ts`
- `frontend/dashboard/src/features/detections/.gitkeep`
- `frontend/dashboard/src/features/incidents/.gitkeep`
- `frontend/dashboard/src/features/investigations/.gitkeep`
- `frontend/dashboard/src/features/landing/ArchitectureExplorer.css`
- `frontend/dashboard/src/features/landing/ArchitectureExplorer.tsx`
- `frontend/dashboard/src/features/landing/HeroPipeline.tsx`
- `frontend/dashboard/src/features/landing/HeroVideo.tsx`
- `frontend/dashboard/src/features/landing/LandingHero.tsx`
- `frontend/dashboard/src/features/landing/PacketToFindings.tsx`
- `frontend/dashboard/src/features/landing/architectureData.ts`
- `frontend/dashboard/src/features/landing/landing.css`
- `frontend/dashboard/src/features/landing/soundEffects.ts`
- `frontend/dashboard/src/features/login/LoginConsole.tsx`
- `frontend/dashboard/src/features/overview/.gitkeep`
- `frontend/dashboard/src/features/pages.tsx`
- `frontend/dashboard/src/features/policy.test.ts`
- `frontend/dashboard/src/features/policy.ts`
- `frontend/dashboard/src/features/workflow.ts`
- `frontend/dashboard/src/hooks/useApi.ts`
- `frontend/dashboard/src/hooks/usePolling.test.ts`
- `frontend/dashboard/src/hooks/usePolling.ts`
- `frontend/dashboard/src/lib/format.test.ts`
- `frontend/dashboard/src/lib/format.ts`
- `frontend/dashboard/src/lib/soc.test.ts`
- `frontend/dashboard/src/lib/soc.ts`
- `frontend/dashboard/src/lib/utils.ts`
- `frontend/dashboard/src/main.tsx`
- `frontend/dashboard/src/services/api.ts`
- `frontend/dashboard/src/services/websocket.ts`
- `frontend/dashboard/src/styles/index.css`
- `frontend/dashboard/src/types/api.ts`
- `frontend/dashboard/src/vite-env.d.ts`
- `frontend/dashboard/tsconfig.json`
- `frontend/dashboard/tsconfig.node.json`
- `frontend/dashboard/vite.config.ts`

### infrastructure (30 tracked files)

- `infrastructure/compose/.gitkeep`
- `infrastructure/docker/Dockerfile.agents`
- `infrastructure/docker/Dockerfile.control-plane`
- `infrastructure/docker/Dockerfile.engine`
- `infrastructure/docker/Dockerfile.frontend`
- `infrastructure/docker/intriqo-postgres.yml`
- `infrastructure/docker/postgres-init/01-create-roles.sh`
- `infrastructure/docker/postgres-init/02-post-migration-grants.sh`
- `infrastructure/kafka/config/.gitkeep`
- `infrastructure/kafka/topics/.gitkeep`
- `infrastructure/nginx/intriqo.conf`
- `infrastructure/observability/grafana/.gitkeep`
- `infrastructure/observability/prometheus/.gitkeep`
- `infrastructure/pgadmin/servers.json`
- `infrastructure/postgres/migrations/.gitkeep`
- `infrastructure/postgres/provision-database.sh`
- `infrastructure/postgres/runtime-role.sql`
- `infrastructure/postgres/seed/.gitkeep`
- `infrastructure/redis/config/.gitkeep`
- `infrastructure/systemd/intriqo-api.service`
- `infrastructure/systemd/intriqo-backup.service`
- `infrastructure/systemd/intriqo-backup.timer`
- `infrastructure/systemd/intriqo-engine.service`
- `infrastructure/systemd/intriqo-proxy.service`
- `infrastructure/systemd/intriqo-renew.service`
- `infrastructure/systemd/intriqo-spool.service`
- `infrastructure/systemd/intriqo-tmpfiles.conf`
- `infrastructure/systemd/intriqo-worker@.service`
- `infrastructure/systemd/intriqo.slice`
- `infrastructure/systemd/intriqo.target`

### ml (55 tracked files)

- `ml/configs/datasets/cicids2017-dev.json`
- `ml/configs/datasets/cicids2017-fixture.json`
- `ml/datasets/processed/.gitkeep`
- `ml/datasets/raw/.gitkeep`
- `ml/evaluation/.gitkeep`
- `ml/experiments/.gitkeep`
- `ml/features/.gitkeep`
- `ml/models/.gitkeep`
- `ml/notebooks/.gitkeep`
- `ml/preprocessing/.gitkeep`
- `ml/pyproject.toml`
- `ml/requirements-runtime.txt`
- `ml/src/intriqo_ml/__init__.py`
- `ml/src/intriqo_ml/attack_classifier.py`
- `ml/src/intriqo_ml/consumer.py`
- `ml/src/intriqo_ml/datasets/__init__.py`
- `ml/src/intriqo_ml/datasets/__main__.py`
- `ml/src/intriqo_ml/datasets/config.py`
- `ml/src/intriqo_ml/datasets/mapping.py`
- `ml/src/intriqo_ml/datasets/native_pcap_v2.py`
- `ml/src/intriqo_ml/datasets/prepare.py`
- `ml/src/intriqo_ml/flow_features.py`
- `ml/src/intriqo_ml/flow_features_v2.py`
- `ml/src/intriqo_ml/inference_v2.py`
- `ml/src/intriqo_ml/ml_transport.py`
- `ml/src/intriqo_ml/ml_worker.py`
- `ml/src/intriqo_ml/models/__init__.py`
- `ml/src/intriqo_ml/models/isolation_forest.py`
- `ml/src/intriqo_ml/models/isolation_forest_v2.py`
- `ml/src/intriqo_ml/models/validation_operating_points.py`
- `ml/src/intriqo_ml/native_v2_eval/__init__.py`
- `ml/src/intriqo_ml/native_v2_eval/__main__.py`
- `ml/src/intriqo_ml/native_v2_eval/alignment.py`
- `ml/src/intriqo_ml/native_v2_eval/build.py`
- `ml/src/intriqo_ml/native_v2_eval/quality.py`
- `ml/src/intriqo_ml/native_v2_eval/replay.py`
- `ml/src/intriqo_ml/native_v2_eval/schema.py`
- `ml/src/intriqo_ml/native_v2_eval/splits.py`
- `ml/tests/integration/test_cpp_feature_stream.py`
- `ml/tests/integration/test_cpp_feature_stream_v2.py`
- `ml/tests/integration/test_isolation_forest_v2_experiment.py`
- `ml/tests/integration/test_ml_inference_replay.py`
- `ml/tests/integration/test_native_v2_eval_corpus.py`
- `ml/tests/integration/test_real_cicids2017_smoke.py`
- `ml/tests/unit/test_dataset_pipeline.py`
- `ml/tests/unit/test_flow_features.py`
- `ml/tests/unit/test_flow_features_v2.py`
- `ml/tests/unit/test_inference_v2.py`
- `ml/tests/unit/test_isolation_forest.py`
- `ml/tests/unit/test_isolation_forest_v2.py`
- `ml/tests/unit/test_ml_transport.py`
- `ml/tests/unit/test_ml_worker.py`
- `ml/tests/unit/test_native_v2_eval_alignment.py`
- `ml/tests/unit/test_native_v2_eval_splits.py`
- `ml/training/.gitkeep`

### pcaps (2 tracked files)

- `pcaps/.gitkeep`
- `pcaps/README.md`

### scripts (62 tracked files)

- `scripts/benchmark/benchmark.sh`
- `scripts/benchmark/flow_feature_benchmark.py`
- `scripts/benchmark/phase7.py`
- `scripts/benchmark/reliability_benchmark.py`
- `scripts/benchmark/runtime_benchmark.py`
- `scripts/benchmark/sink_stall_probe.py`
- `scripts/benchmark/syn_flood_benchmark.py`
- `scripts/benchmark/syn_flood_validation.py`
- `scripts/benchmark/test_reliability.py`
- `scripts/check-credential-fresh.sh`
- `scripts/check-renew-complete.sh`
- `scripts/demo/README.md`
- `scripts/demo/attack-simulator.sh`
- `scripts/deployment/backup-database.sh`
- `scripts/deployment/build-engine-release.sh`
- `scripts/deployment/build-release.sh`
- `scripts/deployment/create-layout.sh`
- `scripts/deployment/install.sh`
- `scripts/deployment/preflight.sh`
- `scripts/deployment/provision-credentials.sh`
- `scripts/deployment/provision-users.sh`
- `scripts/deployment/restore-database.sh`
- `scripts/deployment/rollback-rc5-to-rc3.sh`
- `scripts/deployment/rollback.sh`
- `scripts/deployment/upgrade-rc3-to-rc5.sh`
- `scripts/deployment/verify-deployment.sh`
- `scripts/dev/setup.sh`
- `scripts/dev/start-dev.sh`
- `scripts/dev/stop-dev.sh`
- `scripts/identity-admin.py`
- `scripts/intriqo-renew.py`
- `scripts/intriqo-runtime.sh`
- `scripts/intriqo-spool.py`
- `scripts/lab/demo-profile.sh`
- `scripts/lab/down-intriqo-demo.sh`
- `scripts/lab/down.sh`
- `scripts/lab/generate-demo-traffic.sh`
- `scripts/lab/generate-traffic.sh`
- `scripts/lab/intriqo-demo.sh`
- `scripts/lab/port-scan.sh`
- `scripts/lab/replay-pcap.sh`
- `scripts/lab/reset-intriqo-demo.sh`
- `scripts/lab/reset.sh`
- `scripts/lab/setup-intriqo-demo.sh`
- `scripts/lab/setup.sh`
- `scripts/lab/status-intriqo-demo.sh`
- `scripts/lab/status.sh`
- `scripts/lab/syn-flood.sh`
- `scripts/lab/udp-port-scan.sh`
- `scripts/lab/up-intriqo-demo.sh`
- `scripts/lab/up.sh`
- `scripts/logs-intriqo.sh`
- `scripts/reset-intriqo.sh`
- `scripts/run-agent.py`
- `scripts/smoke-intriqo.sh`
- `scripts/start-demo.sh`
- `scripts/start-intriqo.sh`
- `scripts/status-intriqo.sh`
- `scripts/stop-intriqo.sh`
- `scripts/validation/automatic_workflow.py`
- `scripts/validation/database_tls.py`
- `scripts/validation/operational_recovery.py`

### security-lab (26 tracked files)

- `security-lab/README.md`
- `security-lab/TESTING_GUIDE.md`
- `security-lab/compose/.gitkeep`
- `security-lab/controlled_v2/README.md`
- `security-lab/controlled_v2/capture.py`
- `security-lab/controlled_v2/controller.py`
- `security-lab/controlled_v2/pcap.py`
- `security-lab/controlled_v2/run_isolated.sh`
- `security-lab/controlled_v2/topology.py`
- `security-lab/controlled_v2/traffic.py`
- `security-lab/docker-compose.yml`
- `security-lab/docker/attacker/Dockerfile`
- `security-lab/docker/monitor/Dockerfile`
- `security-lab/docker/monitor/monitor.sh`
- `security-lab/docker/victim/Dockerfile`
- `security-lab/docker/victim/entrypoint.sh`
- `security-lab/generators/.gitkeep`
- `security-lab/pcaps/.gitkeep`
- `security-lab/scenarios/README.md`
- `security-lab/scenarios/normal-traffic.sh`
- `security-lab/scenarios/port-scan-multi-target.sh`
- `security-lab/scenarios/port-scan.sh`
- `security-lab/setup.sh`
- `security-lab/tools/pcap_parser.py`
- `security-lab/traffic/normal-traffic-flows.json`
- `security-lab/traffic/port-scan-flows.json`

### tests (15 tracked files)

- `tests/e2e/.gitkeep`
- `tests/e2e/test_agent_environment.py`
- `tests/e2e/test_demo_lab_scripts.py`
- `tests/e2e/test_demo_topology.py`
- `tests/e2e/test_flow_feature_boundary.py`
- `tests/e2e/test_live_capture.py`
- `tests/e2e/test_ml_inference_integration.py`
- `tests/e2e/test_runtime_stack.py`
- `tests/e2e/test_runtime_token_refresh.py`
- `tests/e2e/test_smoke_freshness.py`
- `tests/e2e/test_syn_flood_live.py`
- `tests/e2e/test_vertical_slice.py`
- `tests/fixtures/.gitkeep`
- `tests/performance/.gitkeep`
- `tests/security/.gitkeep`
