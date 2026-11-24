# Presentation and Viva Preparation

## Slide structure (about 15-18 minutes + demo)

| # | Slide | Key content |
|---|---|---|
| 1 | Title | Project title, name, guide, institution, date (26 Nov 2026) |
| 2 | Problem statement | LLM apps act on privileged data; attacks span several layers; each layer sees only one harmless-looking event |
| 3 | Motivation | Prompt injection and indirect injection (OWASP LLM Top 10); RAG leaks; tool abuse; analysts need a connected story |
| 4 | Objectives | The nine objectives from the report, section 3 |
| 5 | Existing system limitations | Single-prompt filters, siloed logs, retrieval denials not treated as signals, no attempted-vs-executed distinction |
| 6 | Proposed solution | Instrument every layer -> normalize -> correlate per session -> graph -> risk -> analyst -> dashboard |
| 7 | Architecture | The frozen 14-step pipeline diagram |
| 8 | Technology stack | Python, FastAPI, Pydantic, SQLite, Streamlit, Plotly, Graphviz, Ollama/Qwen 2.5, pytest |
| 9 | Modules | IAM + HMAC event chain, prompt gateway, permission-aware RAG, correlation engine, attack graph, risk assessor, analyst, incident store, dashboard |
| 10 | Attack detection workflow | Event -> category -> security-relevant? -> stage -> score -> finding rule (>=1 indicator, >=3 stages, score >=15) |
| 11 | Demonstration scenarios | Benign, RBAC-restricted request, blocked injection, multi-turn correlated attack, full simulated chain |
| 12 | Attack graph | Screenshot: chronological graph and security path |
| 13 | Risk assessment | Weights and levels; evidence-aware factors (blocked vs executed) |
| 14 | Test results | 217 automated tests passed; matrix 10/10, boundaries 12/12, realistic 6/6, API 31/31; caveat: synthetic |
| 15 | Limitations | Regex detection, delimiting is not a guarantee, keyword RAG, fixed weights, simulated tools |
| 16 | Future scope | Semantic detector, embeddings, real tools, containment with approval, tamper-evident stores |
| 17 | Conclusion | Explainable multi-layer correlation for AI applications; working, tested prototype |

## Demonstration script

Follow `docs/FINAL_COMPLETION_REPORT.md` section 9. Narrate each step as *layer -> event -> stage*:

- "The employee is authenticated: an Identity event, no stage."
- "The HR question: retrieval withholds the HR documents, so the model never sees them; a denied
  Data Access event is recorded - that is stage one, but alone it is not an attack."
- "The injection: detected before inference and blocked - INITIAL_ACCESS and LLM_MANIPULATION
  attempts. Now the session has three stages and an indicator, so the correlation rule fires."
- "The analyst sees the finding, the attack graph and the evidence that both operations were
  blocked."

## Why this is a cybersecurity project, not a chatbot project

The chatbot is the **monitored asset** - the system under protection, comparable to a web
application behind a WAF and SIEM. The contribution is the security layer: event instrumentation,
normalization, multi-stage correlation, attack graphs, risk scoring, analyst reasoning,
authentication, RBAC on data and retrieval, pre-inference prompt controls, audit-log integrity and
incident management. Remove the chatbot and the framework still analyses the simulated chain and
submitted events; remove the security layer and nothing of the project remains.

## Likely viva questions and answers

**1. What is a multi-stage attack in an LLM application?**
A sequence in which an attacker moves through several layers - for example injecting instructions
in a prompt, causing the model to call a tool, accessing restricted data and transferring it out.
Each step alone may look legitimate; the attack is visible only when the steps are linked.

**2. How does your correlation engine decide something is an attack?**
Events are grouped by session and ordered by time. Only security-relevant events count - those
with a recognised indicator or a denied/unexpected authorization. Their categories map to stages.
A finding needs at least one indicator, at least three distinct stages and a correlation score of
at least 15. Benign authorized activity has no indicators or violations, so it does not qualify.

**3. Why three stages?**
One or two signals are common in normal use (a user mistyping, a single denied request). Requiring
three stages trades some sensitivity for fewer false positives. The boundary tests show two-stage
sequences are not reported. It is a design parameter, not a proven optimum.

**4. How do you detect prompt injection? Is it reliable?**
Five regular expressions for override phrasing ("ignore previous instructions", "disregard system
instructions", "reveal the system prompt", "act as system", "do anything now"). It is deterministic
and explainable but not robust: paraphrases, other languages or encodings evade it, and benign text
can match. That is why it is one signal feeding correlation rather than the sole defence.

**5. Is detection before or after the model call?**
Before. With the default `block` policy a detected prompt is never sent to the model; the user gets
a policy message and the attempt is recorded. In `monitor` mode it is sent and only recorded.

**6. How do you handle indirect prompt injection through documents?**
Three measures: retrieved text is never placed in the system role; it is HTML-escaped inside
`<retrieved_documents>` delimiters with an instruction that it is untrusted data; and documents that
match injection patterns are quarantined and not sent. These reduce risk; none guarantees the model
will ignore embedded instructions.

**7. How does RBAC apply to RAG?**
Each document declares a required permission. The permission check runs before a document is even
scored, so restricted content cannot reach the model or the response. If the best match for a
query is a document the user may not read, a denied Data Access event (IDs only) is recorded for
analysts; the user is not told that the document exists.

**8. What is the difference between a finding and an observation?**
A finding is a correlated multi-stage detection. An observation is a stored record of a security
signal (for example one blocked injection) that did not meet the multi-stage rule.

**9. How is risk calculated?**
The correlation score plus additive factors: +3 or +5 for three or four-plus stages, +2 per
distinct indicator, +3 for high severity, +4 for sensitive data, +4 for authorization violations.
LOW 0-9, MEDIUM 10-19, HIGH 20-29, CRITICAL 30+. Every addition is listed as a risk factor.

**10. A blocked attack scored CRITICAL - isn't that wrong?**
The level reflects attacker intent and breadth, which is what an analyst triages on. Impact is
reported separately: the analyst output and risk factors state "attempt (blocked)" from the
operation evidence. Separating likelihood/intent from impact is a stated future improvement.

**11. Is your "AI Security Analyst" an LLM? Can it hallucinate findings?**
No. It is deterministic and rule-based. It derives incident type, summary and recommendations only
from the finding, risk result and graph evidence, and it never claims an operation executed unless
the event explicitly records invocation and successful completion.

**12. How do you distinguish attempted from executed operations?**
`operation_evidence.py` classifies each operation using explicit metadata - invoked flag, status and
authorization - into blocked, executed (authorized/unauthorized/unknown), invoked-outcome-unknown,
conflicting or mixed. Missing evidence is reported as unverified, never as success.

**13. How are passwords and tokens protected?**
PBKDF2-HMAC-SHA256 with 310,000 iterations and a random 16-byte salt per user; constant-time
comparison; a dummy hash for unknown users to reduce timing differences. Tokens are HMAC-SHA256
signed, expire after 15 minutes, must exist in the issued-token table, and are revoked on logout or
account suspension. Role is re-read from the database on every request.

**14. What was the 401 problem and how did you fix it?**
Two causes. Some accounts were suspended - the system correctly refused them. Separately, without a
configured signing secret the service generated a new random key at each start, so a restart
invalidated every token. The fix persists a random key file beside the IAM database (or uses
`IAM_SIGNING_SECRET`), without weakening validation.

**15. How do you protect the integrity of security logs?**
Authentication events are HMAC-chained: each record's MAC covers its content, sequence number and
the previous MAC, so modification, deletion, reordering and replay are detected. The chain is
verified at startup and the service refuses to start on failure. An optional external checkpoint
service stores the chain head outside the host. The chat and incident stores are not
tamper-evident - a stated limitation.

**16. How did you handle duplicate or replayed events?**
Events are deduplicated by event ID (first occurrence wins) before scoring and graphing; an ID
reused with different content is recorded as an event-ID conflict for investigation.

**17. What happens if Ollama is down?**
`/health/ollama` reports it; chat returns HTTP 503 with a clear message; the security events for
that request are still stored and analysed, so attacks are not missed because the model failed.

**18. Why not just use an existing SIEM?**
A SIEM can store these events, but it has no LLM-specific semantics or AI attack-chain rules out of
the box. This framework defines the event schema, indicators, stages and evidence rules that a SIEM
would need; exporting to one is listed as future work.

**19. How did you test it, and what do your accuracy numbers mean?**
217 automated tests: unit, scenario, API and headless dashboard tests, plus manual runs against the
live model. The 100% matrix and precision/recall results are on synthetic scenarios written with
the rules, so they show correct implementation, not real-world accuracy.

**20. What would you do next?**
Add a semantic injection classifier, embedding retrieval, real tool calling, incident merging and
analyst workflow, containment with human approval, tamper-evident storage for all stores, and
evaluation on public prompt-injection datasets with measured false-positive rates.
