# Vulnerability discovery strategies (v1.5.0)

ATLAS does not run a list of signature checks. It derives **testable hypotheses from several observations at once**, tests them in a
controlled way where that is allowed, and records what the evidence shows. This extends the existing pipeline (reconnaissance -> evidence ->
hypotheses -> experiments -> findings); it adds no separate subsystem.

## Principles
* **Evidence first.** Every hypothesis cites evidence; hypotheses with no evidence are never created.
* **Automation can confirm a hypothesis; only a person can disprove one or confirm a finding.** A passing test on one resource does not rule out a broader weakness.
* **A finding still needs a human**: an approver, and at least one human-verified evidence item. Nothing in this document changes that.
* **Evidence against is recorded too** (`contradicting_evidence_ids`), never the same record on both sides.
* **Passive by default.** Everything except one experiment type reads evidence ATLAS already holds and contacts nothing.

## The strategies
| Strategy (`hypothesis.strategy`) | How it works here | Active? |
|---|---|---|
| **Invariants** (priority 1) | Security properties that should always hold are derived from what was found (a state-changing route needs authentication; an object-addressed route must enforce ownership; all operations on a resource must be guarded alike; sensitive tables are never exposed to non-owners). Each has a state: `untested`, `holds`, `violated`, `inconclusive`, with evidence. | no |
| **State machine** (`state_machine`, priority 2) | An analyst supplies the documented workflow (states + transitions, each tied to a route). ATLAS compares it with the routes found in source: transitions with no route, transition routes with no authentication check, one route serving several transitions (the handler must check the current state). | no |
| **Cross-layer** (`cross_layer`, priority 3) | Routes, the public API description and database tables are read together. Example: operations on one resource guarded differently, with an owner-scoped table behind them; documentation that promises security the code does not show; sensitive data reachable through undocumented operations. | no |
| **Differential** (`differential`, priority 4) | The `access_differential` experiment: read a designated test resource as its owner, as a second test account, and with no credentials; compare. | **yes, GET only** |
| **Known vulnerability** (`known_vulnerability`, priority 5) | Advisory data you import (nothing is downloaded) is matched to the technologies and versions found. A version match is a hypothesis whose conditions are listed as missing evidence, never a finding. | no |
| **Historical** (`historical`) | Compare with an earlier assessment of the same target: authentication that disappeared, documented security removed, new state-changing routes, security headers lost. Hypotheses cite only current evidence. | no |
| **Configuration** (`configuration`, supporting) | Deprecated TLS versions, untrusted or expiring certificates, missing HSTS/CSP. Always `low`/`medium`: a hardening gap, not proof of an exploitable flaw. | no |
| **Rule** (`rule`) | The original single-observation rules. A documented security requirement for the same operation is now attached as contradicting evidence. | no |

## From observation to conclusion (the ownership example)
1. **Observation**: source analysis finds `GET /orders/{id}` (auth check seen) and `POST /orders/{id}/cancel` (none seen); schema analysis finds an owner-scoped `orders` table.
2. **Correlation**: both routes and the table concern the same resource (`order`).
3. **Invariant**: `consistency:order` - every operation on orders enforces the same authentication and ownership rules.
4. **Hypothesis** (`cross_layer`, linked to the invariant): the operations appear to enforce authentication inconsistently. Assumptions, missing evidence, confidence and a safe validation approach are stored.
5. **Controlled validation**: an approver registers two **test accounts** and designates test resources; an analyst plans an `access_differential` experiment; a *different* approver approves it; it runs three GETs.
6. **Conclusion**: the invariant becomes `violated` / `holds` / `inconclusive` with the result evidence; the hypothesis outcome becomes `confirmed` or `inconclusive`. A person then records a finding from verified evidence.

## Safety of the active test
* Only **GET**, exactly **three** requests, never following redirects, rate-limited (`rate_limit_per_minute`, `max_requests >= 3`).
* **Non-production only**; refused at creation and again at run time.
* **Designated resources only**: the URL must be listed as owned by the owner account (an approver set that, inside the permitted scope, no query strings) and must not be owned by the other account.
* **Human approval by someone other than the requester**; scope and authorization are re-checked at run time.
* **Credentials**: registered by an approver only; stored encrypted; write-only (never returned); sent only to the designated resource of an approved run; never written to evidence, audit details, experiment results, reports or AI prompts (tested on every surface, including all six agents' prompts).
* **Stored result** is statuses, sizes and content hashes: response bodies are never kept. Only identical content counts as a violation; a 200 with different content is `inconclusive` for a person to review.
* Nothing is created, modified or deleted on the target.

## Semantics worth knowing
* **Monotonic invariants.** A violation is sticky: a later passing test on a different resource never clears it; both results stay as evidence.
* **Outcomes** (`hypothesis.outcome`): `confirmed` (testing supports it), `disproven`, `inconclusive`. Automation sets `confirmed` or `inconclusive`; `disproven` is a human decision (`POST /hypotheses/{id}/resolve`). Outcomes do not change `status`: only a human-classified finding validates a hypothesis.
* A differential test with no linked hypothesis finds its property itself (`GET /orders/1002` -> `ownership:GET /orders/{order_id}`).

## Effectiveness metrics (`GET /assessments/{id}/metrics`, `GET /metrics`)
Not the number of vulnerabilities reported. Reported: findings, confirmed rate and false-positive rate (each over findings reported); hypotheses resolved
(confirmed or disproven or validated/refuted; *inconclusive is a result, not a resolution*); per strategy: hypotheses, resolved, outcomes, findings and
confirmed findings (a finding counts toward the strategy of its hypothesis, otherwise `manual`); security-property coverage (tested / total, by category);
duplicates eliminated (from the audit trail of generation runs); median hours from hypothesis to human confirmation; assessment hours per confirmed finding.
Ratios are `null` (not 0) when there is nothing to divide by.

## Inputs you supply
* **Workflow model** (`POST /workflow-models`): `{assessment_id, name, states:[...], transitions:[{from,to,method,path}]}`; recorded as evidence.
* **Advisories** (`POST /advisories/import`, approver): `{advisories:[{advisory_id, product, ranges:[{introduced?,fixed?,last_affected?}], severity?, summary?, conditions?, reference?}]}`; upserted by `(advisory_id, product)`.
* **Test accounts** (`POST /test-accounts`, approver): `{assessment_id, label, kind: bearer|cookie|header, credential_name?, value, owns_resources:[urls]}`.

## Not covered
Tests that write or delete on the target; multi-step or interactive authentication; transition testing against a live workflow; credential types beyond a single
bearer token, cookie or header; automatic advisory download; any production testing. These are deliberately out of scope.
