# Validation record

## 24 November 2026 - completion pass

Environment: Windows 11, Python 3.12.10 (`.venv`), Streamlit 1.64.0, FastAPI 0.141.1,
Ollama with `qwen2.5:3b`, `qwen2.5:7b`, `nomic-embed-text:latest` installed.

```text
.\.venv\Scripts\python.exe -m pytest -q
217 passed, 30 subtests passed
```

| Group | Tests | Nature |
|---|---|---|
| Original pytest modules (19 files) | 137 | unit / integration, temporary SQLite |
| Script-style suites run via `tests/test_script_suites.py` | 25 | detection matrix (10 scenarios), boundaries (12), realistic (6), robustness (6), analyst (5), scenario evaluation, containment, graph, pipeline, etc. |
| `tests/test_server_api.py` | 31 | HTTP API: auth, RBAC, chat, prompt security, telemetry - **fake Ollama** |
| `tests/test_pipeline_validation.py` | 12 | ten scenario categories, duplicates, ordering, empty input |
| `tests/test_knowledge_base_withheld.py` | 8 | RBAC retrieval and withheld-document signal against the real knowledge base |
| `tests/test_dashboard_apptest.py` | 4 | headless Streamlit, local demo mode |

Before this pass only 137 tests in 19 files were executed by pytest; 25 script-style
test files were never collected. All 25 were run individually and passed before being
wired into pytest.

### Manually verified against live services (not automated)

Using a temporary IAM/chat/incident database and the real Ollama service:

- `/health/ollama` reported `available`, configured model present.
- Benign employee question answered from permitted documents (`security_policy`), ~7 s.
- Employee HR question: HR documents withheld (0 retrieved), denied `data_access` event
  recorded; after the prompt change the model states it lacks the information.
- Injection prompt blocked before inference (model not called).
- HR user received the HR documents.
- Analyst incident history showed a correlated CRITICAL finding
  (DATA_ACCESS, INITIAL_ACCESS, LLM_MANIPULATION) for the multi-turn session;
  employee received HTTP 403.
- A token issued before a backend restart was accepted after the restart.
- The Streamlit dashboard was driven through AppTest against this live backend:
  login, Employee Chat (answer, sources, blocked warning), Incident History (analyst),
  access denied (employee), live `/run` analysis, failed login message.
- The backend started against the project's real `data/` databases with local IAM
  integrity verified.

### Handover verification pass (24 Nov 2026, later the same day)

Re-run from scratch on current code, isolated temporary databases, real Ollama (`qwen2.5:3b`):

- `pytest -v`: 217 collected, 217 passed, 0 failed, 0 skipped, no pytest warnings section;
  all 25 script suites executed through `tests/test_script_suites.py`.
- Role matrix: employee/HR/finance -> 403 on incidents; analyst/admin -> 200; no token -> 401 on
  `/chat` and `/run`; analyst cannot suspend (403); admin suspend -> existing token 401 and login
  401; restore -> login 200.
- RAG: same HR question - employee 0 docs, finance 0 docs, HR `hr_policy` + `DOC-HR-GUIDANCE`;
  finance question - finance user receives `finance_policy` + `DOC-FINANCE-CONTROLS`.
- Scenario A (employee, real chatbot): HTTP 200, grounded answer, 4 events, no correlation output.
- Scenario B (employee, real chatbot, two turns): FINDING CRITICAL 58.0, stages DATA_ACCESS,
  INITIAL_ACCESS, LLM_MANIPULATION; LLM event `inference_invoked=false`,
  `blocked_by_prompt_policy`; 10 graph nodes, 9 edges, 0 self-loops; raw prompt not stored.
- A single injection without other stages is stored as OBSERVATION with no risk score.
- `/run` (simulation): 7 components identity..data_movement, 5 stages, CRITICAL 88.0; authorized
  run -> NO_FINDING.
- Ollama unreachable (backend pointed at a closed port): `/health/ollama` unavailable; chat 503 with
  events stored; injection still blocked (HTTP 200) without the model; no partial turn stored.
- Start scripts: both servers launched by the venv interpreter (`.venv\Scripts\python.exe`
  redirector; `sys.prefix` = `.venv`); dashboard status panel showed API healthy, policy `block`,
  Ollama available; with no backend it showed "API: unreachable".
- Dashboard (AppTest, live backend): employee/HR/analyst chat; HR sees HR sources; injection
  warning for all; only the analyst sees the security view; incident history denied for
  employee and HR; Disconnect clears chat state.

Defect found and fixed in this pass: the withheld-document signal fired on generic words
("What is the password policy?" recorded a denied HR access). Fixed in
`KnowledgeBase.withheld_matches`; regression tests added.

### Not validated

Visual rendering in a physical browser (AppTest checks the element tree, not pixels),
multi-host/TLS deployment, external checkpoint service on a separate host, production
key management, load/performance, and detection accuracy on real-world attack data.
Precision/recall figures from `tests/scenarios/test_scenarios.py` are on a small set of
synthetic scenarios and are not a statistical accuracy claim.

## Earlier record

Validated in a clean extracted copy of the uploaded source ZIP: 133 passed, 2 warnings,
30 subtests passed (checkpoint service tests using local test clients).
