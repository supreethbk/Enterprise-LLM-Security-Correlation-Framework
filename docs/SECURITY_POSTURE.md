# Security posture and implementation boundaries

## Implemented in the supplied source snapshot

- Role-based authorization for application and incident-history endpoints.
- Persistent incident-history storage and authenticated API access.
- Employee chat event collection and correlation flow.
- Evidence-aware pipeline outputs for whether sensitive operations were invoked or blocked.
- IAM event-store integrity checks and an optional external checkpoint client.
- Strict checkpoint service endpoints for prepare, commit, abort and current-state retrieval.
- Unit/integration tests for checkpoint sequencing, predecessor matching, authorization and startup handling.

## Important limitations

- The default `CHECKPOINT_MODE=optional` supports local-only operation when no service secret is
  configured. Local integrity checks do not provide an independently anchored freshness value.
- The checkpoint service is a standalone FastAPI app with a shared-secret header. The supplied
  code does not configure TLS, remote deployment, external secret storage, HA, or tamper-proof
  database storage. Its assurance depends on placing it beyond the application host's trust boundary.
- Chat and incident SQLite databases are persistent, but not tamper-evident append-only ledgers.
- Prompt detection is based on pattern/rule signals; semantic false positives and false negatives
  remain possible. Detection runs before inference; `PROMPT_INJECTION_POLICY=block` (default)
  prevents matching prompts from reaching the model, `monitor` only records them.
- Retrieved documents are passed to the model as HTML-escaped data inside delimiters in the user
  turn, with a trust-boundary system instruction. Documents containing injection patterns are
  quarantined (not sent). Prompt wording does not guarantee the model ignores embedded
  instructions.
- RBAC is enforced on retrieval before scoring. When a query best matches a document the user may
  not read, a denied `data_access` event is recorded (document IDs only, analyst-visible).
- Chat responses include correlation output only for roles holding `security:alerts:read`.
- Without `IAM_SIGNING_SECRET`, tokens are signed with a local key file
  (`<IAM db>.signing.key`); protect it like the database.
- Dashboard workspaces were exercised headlessly with Streamlit AppTest, not visually in a browser.
- The `/run` endpoint generates controlled synthetic scenarios. A reported simulated event is not
  proof that a real sensitive-data operation took place.

Treat this as a research prototype, not a production SOC or independently certified security product.
