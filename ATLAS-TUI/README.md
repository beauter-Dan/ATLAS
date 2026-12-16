# ATLAS TUI

The terminal interface for ATLAS CORE. It replaces the earlier web interface: everything runs in your terminal, over SSH, in tmux, on any size of window.

```
pip install -e .            # or: pip install -r requirements.txt
atlas-tui --api-url http://127.0.0.1:8000/api/v1
atlas-tui --demo            # runs ATLAS CORE in-process on synthetic data. Offline: no server, no network
```
Environment: `ATLAS_API_URL`. Demo mode needs `ATLAS-CORE` next to this folder (or `ATLAS_CORE_PATH`) with its requirements installed. Demo users: `admin1 approver1 approver2 analyst1 viewer1`, password `SyntheticPass123!`.

## Responsive by design
| Terminal width | Layout |
|---|---|
| 120+ columns | menu on the left, list and detail side by side |
| 80-119 | menu hidden (`m`), list on top and detail below |
| under 80 | one pane at a time: `Enter` opens the detail, `Esc` goes back; less important columns are dropped |
| under 26 rows | explanatory notes collapse so the data keeps the space |

Dialogs scroll, tabs scroll, and the layout re-flows live while you resize.

## Keys
`m` menu · `[` `]` previous/next page · `ctrl+p` command palette (jump anywhere) · `/` search · `r` reload · `Enter` open · `Esc` back/close · `ctrl+q` quit · `ctrl+l` sign out.
The footer always shows the actions available for the selected item and your role. Actions you may not perform are hidden, not just disabled.

Search accepts filters: `status:pending_approval`, `scope:discovered`, `assessment:baseline`, mixed with plain words.

## What is in it
| Page | What you can do |
|---|---|
| Dashboard | counts, workflow progress, recent activity |
| Targets | register/edit/delete; authorization status; scope per assessment |
| Assessments | create, change status, scope rules, members; **Operations** (`o`): collect now or as a **background job** (queue, check status), analyze source/schema (local files), build architecture, generate hypotheses (all strategies), run AI analysts, generate report. **Strategies** tab: derive security properties, import a workflow model, import and match advisories, compare with an earlier assessment and generate hypotheses from the changes. **Test accounts** tab (approvers): add designated test identities; the credential field is masked, cleared immediately, and never shown again |
| Reconnaissance, Asset inventory, Applications, Databases, APIs, AI analysis | read-only, with confidence/verification/scope badges |
| Architecture | keyboard-navigable map: zones, assets, links; `b` shows trust-boundary crossings only; `B` builds the map |
| Evidence | verify / dispute |
| Security properties | what should always hold (ownership, authentication, consistency, data exposure, state transitions), its state and evidence; record a result (`s`) |
| Hypotheses | strategy, evidence for **and against**, outcome; change status, record an outcome (`u`), plan an experiment from one |
| Experiments | plan (two-step form), submit, approve/reject (never your own), run (confirmation shows URL, request count and whether a credential is sent; a run can take up to a minute because experiments are rate-limited), roll back. **Access differential**: owner / other account / anonymous read of a designated test resource, shown as a plain verdict |
| Findings | create, classify (confirming needs an approver and verified evidence), verify evidence |
| Effectiveness | confirmed and false-positive rates, hypotheses resolved, yield per strategy, security-property coverage, duplicates eliminated, time to confirmation |
| Reports | generate, read in the terminal, export Markdown/JSON/HTML/PDF (PDF needs `pip install -e '.[pdf]'`; files are created mode 0600, never silently overwritten) |
| Settings | profile, server reachability, change password, two-factor setup/disable, **recovery codes** (shown once, can be saved to a private file, regenerate), sessions, sign out everywhere |
| Users (admin) | create, change role, activate/deactivate, one-time reset token, reset two-factor |
| Audit log (admin) | newest first, local search and server-side filters, load older |

## Discovery strategies
See `ATLAS-CORE/docs/DISCOVERY-STRATEGIES.md`. In `--demo` the seeded assessment includes a workflow model, an advisory, an earlier assessment, two test accounts and two draft access-differential
experiments: `/orders/1001` is protected correctly (the property holds), `/orders/1002` is deliberately not (a violation). Submit, approve as `approver2`, run, then watch Security properties,
Hypotheses and Effectiveness change. Nothing leaves your machine.

## Safety properties (tested)
* Tokens stay in memory; nothing is written to disk except reports you export. Refresh is shared so concurrent requests do not revoke the session.
* **Everything that came from a target is untrusted.** Control characters, escape sequences and bidi overrides are stripped, and the text is never parsed as markup, so evidence cannot recolor, rewrite or hijack your terminal.
* Collection, experiment runs and source uploads always ask first and say what will be contacted or sent. The safe choice (Cancel) has focus.
* The server stays the authority on scope, authorization, roles and separation of duties; the TUI only hides what you cannot do and explains refusals.
* Test-account credentials are write-only: masked while typed, cleared on submit, never displayed, listed only as "stored, hidden".
* A plain `http://` API URL to a non-local host triggers a warning on the sign-in screen.

## Tests
```
pip install -e '.[dev]'  && pytest        # needs ATLAS-CORE's requirements for the demo-backed UI tests
```
Unit tests (client, refresh, errors, validation, sanitizing, file safety) plus end-to-end tests that drive the real UI against an in-process backend: sign-in, every page per role, breakpoints, drill-down, role gating, separation of duties, escape-sequence injection, collection confirm and skip, forms, architecture filter, admin pages, sign-out.

## Limits
* Background collection needs the Celery worker and Redis from ATLAS-CORE; demo mode does not run them. Against a real stack it was verified end to end (queue, poll, result, access control).
* Two-factor recovery codes are shown once; lose both device and codes and an administrator must reset it.
* User, member and scope management follow the server's rules: a non-approver cannot create scope rules, by design.
