# ATLAS CORE — Phase 13 Verification Report

## 0. Environment (everything below was actually executed here)
Python 3.12.3 · **PostgreSQL 16.15** (Ubuntu package, local) · **Redis 7.0.15** · SQLAlchemy 2.1.8 · Alembic 1.20.1 · FastAPI 0.162.0 ·
Starlette 1.10.0 · psycopg 3.3.8 · redis-py 8.1.0 · Celery 5.6.3 · pytest 9.2.0. One host, one PostgreSQL instance, one Redis instance.

## 1. Baseline (before any change)
| Check | Result |
|---|---|
| Existing suite on SQLite | **24 passed**, 1 warning (third-party Starlette `TestClient`/httpx deprecation), 0 failures |
| Existing suite re-pointed at PostgreSQL | **23 passed** (the SQLite-only migration test excluded). Caveat: that harness shared **one** DB session across all requests, so it could not reveal per-request transaction, locking or concurrency problems |
| `alembic upgrade head` (0001) on PostgreSQL | applied cleanly; `alembic check`: no model/migration drift |
| Code inspection of the previous summary's claims | Mostly accurate, but see §1.1 — several claims were weaker than stated |

### 1.1 Corrections to the earlier (Milestone 1–12) summary
* "Append-only audit log" — was only true by API convention; no database enforcement existed. Now enforced by a PostgreSQL trigger.
* "Strict scope enforcement" — collectors checked the bare **host**, so `url_prefix` rules were never applied to what collectors actually requested; redirect targets were not classified; no private-address guard.
* "Rate limiting" — in-process only, keyed on the raw `Authorization` header.
* "Background jobs" — the task relied on `run_collection`'s per-host checks; it did not verify that the *queuing user* was still active or still a member.
* "Authentication and authorization" — global roles only (any analyst could read/modify any assessment); tokens were stateless and unrevocable.
* The 24-test count was accurate, but none of the tests covered access control, token lifecycle, redirects, concurrency or PostgreSQL behaviour.

## 2. Final results
| Run | Result |
|---|---|
| **PostgreSQL 16.15 + Redis 7.0.15** (`ATLAS_TEST_DATABASE_URL` set) | **157 passed, 0 failed, 0 skipped**, 1 warning (same third-party deprecation), ≈44 s |
| **SQLite + Redis** | **138 passed, 0 failed, 19 skipped** (the 19 `@pytest.mark.pg` tests, which require PostgreSQL), 1 warning |
| `alembic upgrade head` / `downgrade 0001` / `upgrade head` on PostgreSQL | all succeeded; `alembic check`: **no drift**; current = `0002 (head)` |

Per file (PostgreSQL run): access_control 11 · ai 3 · api_flow 9 · audit_logging 4 · auth 18 · contract 3 · health 2 · intel 4 · postgres 19 · ratelimit 9 · regression 10 · scope 4 · scope_audit 61. Total **157**.

**One unexplained transient failure:** in a single full PostgreSQL run, one test's *fixture* (`scratch_url`, which creates a throw-away
database) errored. It did not recur in the next **five** consecutive runs (four full, one module), and I could not capture the message.
The most likely cause is a transient `CREATE DATABASE` failure; a retry was added to the fixture. Root cause is **not** established.

## 3. Requirement-by-requirement
### Part 2 — PostgreSQL
| Requirement | Evidence |
|---|---|
| Models against PostgreSQL | whole suite runs against PG through `alembic upgrade head`; `test_foreign_keys_checks_and_uniques` |
| Migrations / fresh install | `test_fresh_install_creates_every_table_and_matches_models` (empty DB → all tables, version 0002, trigger present) |
| Migration upgrade with data | `test_upgrade_path_preserves_and_backfills_existing_data` (0001 → 0002 with legacy rows; owner backfill; defaults; downgrade removes objects; re-upgrade) |
| Foreign keys / cascades / SET NULL | `test_foreign_keys_…`, `test_cascades_set_null_and_audit_survival` |
| Constraints (CHECK/UNIQUE) | same tests: invalid status/env/kind/confidence/permission/role, experiment bounds, non-whitelisted experiment type, duplicates |
| Transactions & rollback | `test_transaction_rollback_and_savepoints`, `test_failed_collector_leaves_no_partial_rows…` |
| Pagination / filtering / sorting | `test_pagination_filtering_sorting_are_consistent` (120 rows: no gaps/overlap, asc/desc, combined filters, invalid params, injection string), `test_boolean_filter_on_postgres` |
| Value-length errors (PG enforces varchar limits) | `test_overlong_values_are_422_not_500`, `test_data_error_handler_maps_to_422` |
| Concurrency (real parallel connections) | 16 racing inserts → exactly 1 row; 6 racing experiment runs → **1 execution, 1 outbound request**; racing approvals; racing hypothesis generation (no dupes/errors); 4 racing collections; racing membership upserts; racing refresh with one token → exactly 1 success; 10 racing bad logins → lockout |
| Audit immutability | `test_audit_log_is_append_only_in_the_database` |

### Part 3 — Access control — `test_access_control.py` (11 tests)
Stranger sees nothing in 12 list endpoints and gets 404 on 23 write/trigger endpoints; stranger who is a *global approver* still blocked;
read-only member; permission capped by global role; analyst member limited by assessment permission; approval and confirmation need
assessment-level approver; membership management rules, immutable owner, removal revokes access immediately; admin bypass; target visibility
and authorization-record edit restriction; denials audited.

### Part 4 — Authentication — `test_auth.py` (18 tests)
Hash format/legacy upgrade, password policy, token expiry/revocation/hash-only storage, logout-all/deactivation, refresh rotation + reuse
detection + expiry, lockout and expiry of lockout, indistinguishable unknown user, audited failures without passwords, change-password
session revocation, admin-issued and self-service reset (single-use, expiry, hashed, no enumeration, delivery interface), TOTP RFC 6238
vectors, MFA enroll/activate/login/replay/admin reset, no credentials in responses/logs/audit/422/AI prompts.

### Part 5 — Scope audit — `test_scope_audit.py` (61 tests)
Nothing requested when assessment inactive/authorization expired/host out of scope/excluded (spies on HTTP, DNS, TLS, RDAP, CT);
discovered assets stay unauthorized; 10 classification tricks (userinfo, suffix, query, trailing dot, case, port…); 12 malformed/dangerous
URLs rejected before any request; `url_prefix` boundaries; IDNA; redirects (out-of-scope, excluded, in-scope+relative, 3rd hop, loop bound,
6 dangerous targets, in-scope name resolving to private address, loopback initial host); per-path checks for API-doc probes; decisions logged
for allow and deny with query strings removed; experiments re-check at run time and never follow redirects; background jobs rejected after
pause / deactivation / membership revoked / read-only / authorization expiry / no actor, and skip hosts excluded after queueing; endpoint
fail-fast; **real Celery worker + Redis broker round trip** with result isolation between assessments.

### Part 6 — Distributed rate limiting — `test_ratelimit.py` (9 tests)
Two Redis clients share one budget and are atomic under 100 concurrent hits (exactly 20 winners); sliding window expires; middleware keys
are hashed; fail modes (memory / closed 503 / open); **two separate uvicorn server processes sharing only Redis enforce one budget
(20 OK + 10×429 of 30 alternating requests)** and a control run with the in-memory backend allows all 30 — showing the Redis result is
due to shared state; auth brute-force bucket not evadable by rotating usernames or spoofing `X-Forwarded-For`.

### Parts 7–8 — Regression & docs
`test_regression.py` (envelope for 401/403/404/405/409/422, no input echo, CORS, security headers, size limits, production-secret guard,
forged `confirmed` rejected, no partial data after collector failure), `test_audit_logging.py` (lifecycle + security events, admin-only,
no write path, scrubbing). Documentation updated: README, SECURITY, this report, SECURITY-REVIEW, and `ATLAS-SHARED/integration/*`.

## 4. Defects found while verifying (all fixed; each has a regression test)
Detailed in `SECURITY-REVIEW.md`. Those **reproduced by a failing test during this phase**: duplicate route extraction (Python decorators
matched by two regexes), `Location`-header and denial-reason query strings (tokens) persisted in evidence/audit, assessment audit rows not
linked to the assessment, enqueue-before-commit in the job endpoint, `value` filter missing on assets. Those found **by code inspection** (not
reproduced on the old code, guarded by new tests): the F-01…F-09 class listed in the security review.

## 5. NOT verified — be explicit
* Real network transports (`_http`, `_tls`, `_dns`, `_ct`, `_rdap`) were **never run** (phase rule: no collectors against external infrastructure). Their parsing/guards are covered through fakes only.
* Other PostgreSQL versions (≤15, 17), managed PostgreSQL, PgBouncer, replicas; Redis Sentinel/Cluster; multi-host deployment.
* Behaviour under load; performance of per-request token lookups; many-worker uvicorn/gunicorn (two server processes were tested).
* DNS-rebinding between the address guard and the connection (documented residual risk).
* The AI providers (`anthropic`, `openai_compatible`) were not called; only the offline provider and a fake were used.
* The web interface was removed in 1.3.0; the terminal client `ATLAS-TUI` is tested separately (see its README). CORE changed only by the `--no-report-file` seed flag.

---
## 6. Addendum — v1.2.0 (interface integration), verified after Phase 13
Changes: `GET /dashboard/summary`; `organization` on targets (migration `0003`); `role_denied` audit events; the **interface was wired to the real contract**
(sign-in, token refresh, error envelope, mappers, Targets pages) and given a test suite.

| Run (all executed) | Result |
|---|---|
| Backend on **PostgreSQL 16.15 + Redis 7.0.15** | **163 passed**, 0 failed, 0 skipped (was 157; +6 `test_dashboard`, role-denial, organization) |
| Backend on SQLite + Redis | **144 passed**, 0 failed, 19 skipped (PostgreSQL-only tests) |
| `alembic upgrade head` / `check` on PostgreSQL | `0003 (head)`; "No new upgrade operations detected" |
| Web interface unit + component tests (vitest + jsdom; interface since removed in 1.3.0) | **69 passed** (API client incl. refresh single-flight and rotation, mappers, services, validation, sign-in/MFA/lockout/session-loss flow, role-gated forms, list/detail pages, whole app in demo mode) |
| Interface **end-to-end** against a live backend on PostgreSQL (real services, no mocks) | **9 passed**: wrong-credential error codes; analyst list/detail/per-assessment scope/dashboard; create/edit with server-side refusal of a *forged* authorization edit and of duplicates; viewer read-only; second user sees nothing and gets 404; transparent refresh with rotation + replay detection; server-side revocation signs the client out; logout revokes; CORS preflight |
| Interface production build | succeeds |

Defects found by these tests (all fixed): an unused/incorrect `distinct()` usage raising a SQLAlchemy warning in the new dashboard query (caught by the warning
check, fixed with `select(col).distinct()`). Test-harness bugs fixed along the way (e.g. a `beforeEach` that returned a mock, which vitest then invoked as a cleanup hook) were not application defects.

**Still not verified:** the interface in a real browser (including real CORS enforcement); the other eight screens (not built); load behaviour; everything
listed in §5 above.

---
## 7. Addendum — v1.2.1 (Assessments screen)
Built the interface's **Assessments** section (list, create, detail with status transitions, scope rules, members) against the real contract.
Verified (all executed): backend **PostgreSQL 164 passed**, SQLite 145 passed + 19 skipped; interface **116 unit/component tests passed**, production build OK;
interface **end-to-end 17 passed** against a live backend on PostgreSQL (the 8 new tests cover assessment lifecycle across analyst / approver-non-member /
admin / approver-member: 403 for an analyst changing scope or status, 404 for a non-member, owner immutability, `scope_required` before activation, activation after a
permitted rule exists, `invalid_transition`, duplicate-rule `conflict`, invalid-rule `invalid_scope_rule`, rule/member removal, dashboard reflecting the new assessment).

**Defect found by wiring the screen to the live backend (fixed, regression-tested):** `GET /assessments/{id}/members` omitted the **owner**, because ownership is
stored on the assessment rather than as a membership row. `test_member_list_includes_the_owner_once_and_first` guards it (including no duplicate when a legacy
membership row also exists). The interface's own mock backend had hidden this: it listed the owner, the real server did not — a reminder that the E2E suite, not the mock, is the proof.

**Still not verified:** a real browser; the remaining interface screens (Assets, Observations, Architecture, Hypotheses, Experiments, Findings, Reports) are not built;
no UI yet to trigger collection/experiments/AI/reports; load; everything in §5.

---
## 8. Addendum — Experiments and Findings screens
Built **Experiments** (list, create, detail with submit / approve / reject / run / roll back) and **Findings** (list, detail with evidence verification and classification),
plus a Dashboard-independent change to the shared data hook. No backend change: the API contract stays at v1.2.1.

Verified (all executed): interface **163 unit/component tests passed** (incl. role-gated actions, the run-confirmation step, separation-of-duties hiding, finding confirmation hints,
and three whole-app demo workflows), production build OK; interface **end-to-end 24 passed** against a live backend on PostgreSQL. The new e2e tests prove, with real users and the real server:
out-of-scope / excluded / userinfo / non-web-port experiment targets are refused (`scope_violation`) and a blank rollback plan is refused (`rollback_required`); running before approval is refused
(`approval_required`); an analyst cannot approve (global role); a requester cannot approve their own experiment (`separation_of_duties`) but a different approver can; rolled-back experiments accept no
further actions (`invalid_state`); viewers are read-only; rationale is required for false positives; an analyst-level member cannot confirm; an approver cannot confirm on unverified or disputed evidence
and can once a person verifies it. **The e2e suite never runs an experiment** — confirmed from the audit log of the test database: the only `experiment.run` is the offline seed's fake-transport run.

Defects found while building/testing (all fixed):
* A page called `reload().catch(...)` although the hook's `reload` returns nothing — would have thrown a `TypeError` on the "state changed under us" path (surfaced as an unhandled error in the test run).
* `useApi.reload()` blanked the whole page to a spinner, destroying form state and the "saved" notice. Reload is now *soft* (keeps data visible); only a change of inputs (e.g. another id) clears data, so one record
  is never shown as another. Covered by 4 new hook tests including a stale-response race.
* A helper (`formatDateTime`) was imported but missing — caught by the production build.

**Still not verified:** a real browser; the remaining screens (Assets, Observations, Architecture, Hypotheses, Reports) and UI triggers for collection/analysis/report generation are not built; running an experiment from the
UI against a real target has never been exercised (deliberately); load; everything in §5.

---
## 9. Addendum — Operations panel, Hypotheses and Reports screens
Built: an **Operations** panel on the assessment page (collection, source and schema analysis, architecture map, hypothesis generation, AI analysts, report generation), **Hypotheses**
(list/detail/status/plan-an-experiment) and **Reports** (list/detail with sandboxed HTML preview and JSON download). The API client gained a raw-text option for the report HTML.
No backend change (contract v1.2.1).

Verified (all executed): interface **197 unit/component tests passed**, production build OK; interface **end-to-end 33 passed** against a live backend on PostgreSQL (backend suites unchanged and
re-run from the extracted package, see below). The 9 new e2e tests check, with real users and the real server: hosts that are out of scope or excluded are **skipped with reasons and nothing is
collected**, unknown collectors are refused; source analysis (routes/auth/frameworks) and schema analysis (technology inferred from SQL syntax only, at low confidence; declared technology at high
confidence; otherwise `unknown`) are recorded as evidence; architecture and hypotheses generation; hypotheses cite evidence and carry a validation approach; status can be set by analysts only and an invalid status is refused;
the offline AI provider only restates evidence as direct observations and unknown agents are refused; reports are generated, listed and their HTML fetched as text; viewers are refused every operation (403) but can read;
a user without access gets 404 for the report and every operation; a >5 MB upload is refused by the server as well as the UI.

**Proof that the e2e did not contact any host** (queried from the test database's audit log): exactly one `collect` row exists — the offline seed's fake-transport run on `example.test`; the e2e's refused hosts
appear only as `scope_decision … denied`, and there is no allowed decision for any other host. The e2e never runs an experiment either.

Defects found this round: **no new application defects** (the tests passed against the real server on first run). One test-isolation issue in the demo-mode mock store (module-level state shared between tests) was fixed in the test.

**Still not verified:** a real browser; the Assets, Observations and Architecture screens are not built; real collection and experiment runs from the UI against a real target (deliberately never done); load; everything in §5.

---
## 10. Addendum — remaining screens and Settings; API v1.2.2
Built the last seven navigation screens — **Asset inventory, Reconnaissance, Applications, APIs, Databases, Architecture, AI analysis** — and **Settings** (change password, two-factor, active sessions).
After this, no navigation item is a placeholder. Backend change: login with a correct password and a wrong or replayed one-time code now returns `invalid_mfa` (was `invalid_credentials`) — see CHANGELOG 1.2.2 and SECURITY-REVIEW F-18.

Verified (all executed): backend **PostgreSQL 16.15 + Redis: 166 passed**; SQLite: **147 passed**, 19 PostgreSQL-only skipped (+2 new backend tests: user-initiated MFA disable, which had **no coverage before**, and wrong-code lockout/error-code behaviour);
interface **241 unit/component tests passed**, production build OK; interface **end-to-end 44 passed** against a live backend on PostgreSQL. The 11 new e2e tests check, with real users and the real server: asset scope states are server-computed
and nothing is authorized unless a human-written rule covers it; reconnaissance shows only passive-collection categories, all evidence-backed; technologies carry versions only as disclosed; "authentication not detected" is `null`, never `false`;
APIs distinguish declared security; schema technology is declared (high) vs inferred (low), tables carry keys, relationships and sensitivity; every architecture relationship cites evidence and a confidence and third-party links cross a trust boundary;
AI-analysis lists only non-direct statements; viewers can read every list while a user without access sees none (empty lists, 404 on details); password change (wrong current / weak / username-containing refused; other sessions revoked, this one kept; old
password stops working); sessions list and *Sign out everywhere*; MFA with **real time-based codes** — enroll, activate, disable (fresh code + password), required at sign-in, wrong/replayed/old-step codes refused, administrator recovery.

**Proof the e2e contacted no host** (audit log of the test database): one `collect` row (the offline seed's fake-transport run on `example.test`) and one `experiment.run` (also the seed's). Nothing else.

Defects found this round: **F-18** (misleading `invalid_credentials` for a wrong one-time code — real, fixed, tested on both layers); a **backend coverage gap** (MFA disable) closed; a test-order dependency in an e2e assertion
(two `shop` schemas) fixed in the test. Test-harness issues (`vi.mock` hoisting with a context that imports the mocked service; ambiguous queries matching both a filter option and a table badge) were not application defects.

**Still not verified:** a real browser; real collection / experiment runs from the UI against a real target (deliberately never done); load; everything in §5. Not built: background-job collection UI, interactive architecture graph, user/role administration UI, audit-log viewer.

## v1.4.0 verification (MFA recovery codes; terminal client)
Re-run on PostgreSQL 16 (Ubuntu package) and Redis 7 in a fresh environment:

| Run | Result |
|---|---|
| Backend, PostgreSQL + Redis (`ATLAS_TEST_DATABASE_URL`) | **170 passed, 0 failed, 0 skipped** (was 166; +4 recovery-code tests) |
| Backend, SQLite, no Redis | **145 passed**, 25 skipped (19 PostgreSQL-only, 6 Redis-only) |
| Migrations on PostgreSQL | `upgrade head` -> `downgrade 0001` -> `upgrade head` clean; head `0004`; models and migrations show no drift |
| Live stack (uvicorn + Celery worker + Postgres + Redis, real HTTP) | login, queue job, status polling and result OK; out-of-scope host skipped and never contacted; non-member 404 on job read and enqueue; viewer 403 on enqueue; audit `job.queued` written |

One test pinned the migration head as `0003`; it now reads the head from the migration scripts so a new migration cannot break it again.
Not verified: real AI provider calls, PgBouncer/managed Postgres/Redis Sentinel or Cluster, multiple API replicas.


## v1.5.0 verification (discovery strategies)
| Run | Result |
|---|---|
| Backend, PostgreSQL 16 + Redis | **215 passed, 0 failed, 0 skipped** (was 170; +45 discovery tests) |
| Backend, SQLite | 190 passed + 25 skipped without Redis; 196 passed + 19 skipped (PostgreSQL-only) with Redis |
| Terminal client | **35 passed** (units, every page per role, breakpoints, recovery codes, strategies, end-to-end access-differential through the UI, write-only credentials) |
| Migration `0005` | PostgreSQL: up, down (with an `access_differential` experiment present, which the downgrade removes), up, down to `0001`, up; no model/migration drift on PostgreSQL or SQLite |
| Live stack (uvicorn + PostgreSQL over real HTTP) | seeded data shows all strategies; analyst provisioning credentials 403; requester approving own experiment 403; run with an unreachable host fails safely; **no credential string anywhere in API output** (experiments, evidence, observations, hypotheses, invariants, accounts, findings, reports, audit log); stored credential is ciphertext |

Credential secrecy is tested on every surface above and on the prompts of all six AI agents (captured with a spy provider).

Defects found and fixed while building (kept here because they changed behaviour):
* A later *passing* differential test overwrote an earlier *violation* on the shared property. Violations are now sticky and both results are kept as evidence.
* A single passing resource marked a broad hypothesis `disproven`. Automation now only sets `confirmed` or `inconclusive`; `disproven` is a human call. `inconclusive` no longer counts as "resolved" in the metrics.
* One source analysis backs many routes with a single evidence record, so it was listed as both supporting and contradicting evidence. A record is never on both sides now.
* A differential test created without a linked hypothesis recorded nothing. It now finds its property from the URL (`GET /orders/1002` -> `ownership:GET /orders/{order_id}`).
* `MetricsView._render` shadowed a Textual internal and crashed painting; the architecture page showed nothing when more than one assessment existed; the 15 s client timeout would have cut off a rate-limited run (long operations now use 180 s); SQLite demo failed under parallel UI requests (opt-in `ATLAS_SQLITE_SERIALIZE=1`, used by `--demo` only).

Not verified: a real AI provider; a real target (the sandbox has no network, so the differential test was exercised with fake transports and, live, only its failure path); PgBouncer / managed or clustered Postgres/Redis; multiple API replicas.
