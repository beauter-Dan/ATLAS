# Interface gap analysis (v1.5.0)

The web interface was removed. `ATLAS-TUI` is the only client. Every endpoint a user needs is covered; status below.

| Area | Status |
|---|---|
| Sign-in, MFA code, lockout/rate-limit messages, refresh, sign-out | done |
| Dashboard, targets, assessments, scope rules, members | done |
| Collection: synchronous and **background jobs** (queue + status) | done (was "still open") |
| Source and schema analysis from local files | done |
| Architecture **interactive map** (zones, links, boundary filter, build) | done (was "still open") |
| Evidence verify/dispute, hypotheses, experiments (separation of duties), findings (confirmation rules) | done |
| Reports: generate, read, export MD/JSON/HTML/PDF | done |
| **User and role administration** | done (was "still open") |
| **Audit log review** | done (was "still open") |
| Settings: password, two-factor, **recovery codes**, sessions | done |
| **Security properties** page (state, evidence, record a result) | done (1.5.0) |
| Hypotheses with strategy, evidence for/against, outcomes | done (1.5.0) |
| Access-differential experiment: two-step planning, confirmation naming what is sent, readable verdict | done (1.5.0) |
| Operations: strategies (derive, workflow import, advisories, comparison/history) and **test accounts** (write-only credentials) | done (1.5.0) |
| **Effectiveness** page (quality, per-strategy yield, coverage, efficiency) | done (1.5.0) |

Not done, by design or dependency: scope rules for non-approvers (server rule); running background jobs in demo mode (needs worker and Redis).
