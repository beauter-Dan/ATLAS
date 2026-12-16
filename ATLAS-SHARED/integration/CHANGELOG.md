# ATLAS API Changelog

## 1.5.0 - discovery strategies (additive; no breaking change)
- **Added** security properties (`invariants`), documented workflow models, operator-imported advisories, designated test accounts, effectiveness metrics, assessment comparison and historical hypotheses. See `ATLAS-CORE/docs/DISCOVERY-STRATEGIES.md`.
- **Added** experiment type `access_differential` (GET only, three requests, non-production, designated resources, approval by a different approver). Credentials are encrypted, write-only and never reach evidence, audit details, results, reports or AI prompts.
- **Changed (additive)** hypotheses: `strategy`, `contradicting_evidence_ids`, `outcome`, `outcome_rationale`, `invariant_id`. `POST /assessments/{id}/hypotheses/generate` runs all passive strategies and returns `by_strategy`, `skipped_duplicates`, `invariants_created`. Reports gain `invariants` and `metrics`.
- **Semantics:** invariant violations are sticky; automation may set outcome `confirmed` or `inconclusive` but never `disproven` and never changes hypothesis `status`.
- **Database:** migration `0005` (tables `invariants`, `test_accounts`, `advisories`, `workflow_models`; hypothesis columns; `experiments.experiment_type` constraint). Downgrade deletes `access_differential` experiments, which the old constraint cannot hold.
- Demo/dev only: `ATLAS_SQLITE_SERIALIZE=1` makes SQLite serialise transactions (WAL, busy timeout) for parallel UI requests. Default behaviour is unchanged.

## 1.4.0 - MFA recovery codes (additive; no breaking change)
- **Added** `recovery_code` (optional) on `POST /auth/login`; sign in with it instead of `totp_code`. Single use; wrong codes count toward lockout and return `invalid_mfa`.
- **Changed (additive)** `POST /auth/mfa/activate` response now includes `recovery_codes` (10) and `note`. Clients must show them once; they cannot be retrieved again.
- **Added** `GET /auth/mfa/recovery-codes` (`{remaining,total}`) and `POST /auth/mfa/recovery-codes {password,code}` to regenerate (replaces the old set).
- Disabling MFA, admin MFA reset and re-enrollment delete existing codes. Audit actions: `auth.mfa_recovery_generated`, `auth.mfa_recovery_used` (counts only; never the codes).
- **Database:** migration `0004` (`mfa_recovery_codes`: hash only, unique, cascade on user delete).

## 1.3.0 - terminal client (no API change)
- The web interface (`ATLAS-INTERFACE`) was **removed**; `ATLAS-TUI` (responsive terminal UI) replaces it and covers the previously open items: background-job collection, architecture map, user/role administration, audit-log review.
- `scripts/seed_synthetic.py` gained `--no-report-file` (used by `atlas-tui --demo` so the demo never rewrites `sample_data/`). No other CORE change.

## 1.2.1 — fix (no contract shape change)
- `GET /assessments/{id}/members` now **includes the owner** (first entry, `is_owner: true`, permission = the owner's effective permission, i.e. capped by their global role). Previously the owner was omitted because ownership is stored on the assessment, not as a membership row. Found while building the interface's Assessments screen.

## 1.2.0 — interface integration (additive; no breaking changes)
- **Added** `GET /dashboard/summary` (viewer+): `{targets, active_assessments, assets, technologies, pending_hypotheses, confirmed_findings, assessment_progress[{id,name,status,percent}], recent_activity[{id,timestamp,message}]}`. Everything is filtered by the caller's access. `percent` = workflow stages completed out of 7 (scope defined, activated, data collected, analyzed, experiment completed, finding recorded, report generated). `recent_activity` exposes only coarse labels (no actors, no audit details).
- **Added** `organization` (optional, ≤200 chars) on targets (`POST/PATCH/GET /targets`). Migration `0003`.
- **Audit:** refusals by global role are now recorded as action `role_denied`.

## 1.1.0 — Phase 13 (verification & hardening)  ⚠ contains client-visible changes
**Breaking / behavioural**
- **Tokens:** `POST /auth/login` now returns `{access_token, refresh_token, token_type, expires_in, user}`. Access tokens are opaque, expire after **15 min** (was 1 h signed token); use `POST /auth/refresh`. Old tokens issued before the upgrade are invalid.
- **Per-assessment access control:** users only see assessments they own or are members of. Everything else → **404**. Lists of assessments, targets and every child resource are filtered. Previously any analyst saw everything.
- Creating an assessment makes the caller its **owner**. `scope-rules` writes, assessment status changes need **approver** (global and assessment-level). Editing a target's `authorization_*` fields needs a global approver.
- Password policy enforced on user creation (≥12 chars, not common, no username). `POST /auth/users` may now return `weak_password` 422.
- Login may return **429 `account_locked`**; auth endpoints have their own per-IP rate limit.
- Scope: redirects are authorized per hop; URLs with userinfo/backslashes/odd ports/schemes are rejected (`scope_violation` 403); hosts resolving to non-public addresses are refused unless an `ip`/`cidr` include rule exists.
**Added**
- Auth: `/auth/refresh`, `/auth/logout`, `/auth/logout-all`, `/auth/sessions`, `/auth/change-password`, `/auth/mfa/{enroll,activate,disable}`, `/auth/password-reset/{request,confirm}`, `GET /auth/users`, `PATCH /auth/users/{id}`, `POST /auth/users/{id}/password-reset`, `DELETE /auth/users/{id}/mfa`, `GET /auth/users/lookup`; audit-log filters `action`, `outcome`.
- Membership: `GET /assessments/{id}/members`, `PUT|DELETE /assessments/{id}/members/{user_id}`.
- Jobs: `POST /assessments/{id}/collect/jobs`, `GET /assessments/{id}/collect/jobs/{job_id}`.
- `assets` filter `value`. Error codes listed in API-CONTRACT.md. CORS allow-list, security headers, upload size limits.
**Fixed**: duplicate route extraction; query strings (tokens) no longer stored in evidence/audit; assessment audit rows now carry `assessment_id`.
**Database:** migration `0002` (sessions, members, reset tokens, MFA columns, `assessments.owner_id`, PostgreSQL audit-log immutability trigger).

## 1.0.0
Initial contract (Milestones 1–12). **0.1.0**: `GET /api/v1/health`.
