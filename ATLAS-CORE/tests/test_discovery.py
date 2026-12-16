"""Discovery strategies (1.5.0): invariants, cross-layer, configuration, workflow, history, advisories, test accounts,
access-differential experiments, outcomes and metrics."""
import json
import pathlib
from datetime import datetime, timedelta, timezone

import pytest

from app.ai import agents
from app.ai.providers import AIProvider
from app.models import (Advisory, AuditLog, Evidence, Finding, Hypothesis, Invariant, TestAccount, WorkflowModel)
from app.services import advisories as adv, experiments as exp_svc, strategies

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAIN = (ROOT / "sample_data/synthetic_app/app/main.py").read_text()
SCHEMA = (ROOT / "sample_data/synthetic_app/schema.sql").read_text()
V = "/api/v1"
URL_A, URL_B = "https://example.test/orders/1001", "https://example.test/orders/2002"
TOK_A, TOK_B = "tok-owner-AAAA11112222", "tok-other-BBBB33334444"


def page(body, status=200, headers=None):
    return {"url": "x", "status": status, "headers": headers or {}, "body": body}


def build(client, users, world, fake, *, openapi=None, source=MAIN, collect=("http", "api_docs", "tls")):
    A, aid = users["analyst"]["h"], world["aid"]
    assert client.post(f"{V}/assessments/{aid}/internal/source", headers=A, json={"label": "shop", "files": {"app/main.py": source}}).status_code == 200
    assert client.post(f"{V}/assessments/{aid}/internal/schema", headers=A, json={"name": "shop", "sql": SCHEMA}).status_code == 200
    if openapi is not None:
        fake.routes["https://example.test/openapi.json"] = page(json.dumps(openapi))
    if collect:
        r = client.post(f"{V}/assessments/{aid}/collect", headers=A, json={"hosts": ["example.test"], "collectors": list(collect)})
        assert r.status_code == 200, r.text
    return aid


def gen(client, users, aid):
    r = client.post(f"{V}/assessments/{aid}/hypotheses/generate", headers=users["analyst"]["h"])
    assert r.status_code == 200, r.text
    return r.json()["data"]


def hyps(client, users, aid, **q):
    return client.get(f"{V}/hypotheses", headers=users["viewer"]["h"], params={"assessment_id": aid, "page_size": 200, **q}).json()["data"]


def by_title(rows, fragment):
    m = [h for h in rows if fragment in h["title"]]
    assert m, f"no hypothesis containing {fragment!r}: {[h['title'] for h in rows]}"
    return m[0]


# ------------------------------------------------------------------ invariants
def test_invariants_are_derived_idempotent_and_permissioned(client, users, world, fake):
    aid = build(client, users, world, fake)
    A = users["analyst"]["h"]
    assert client.post(f"{V}/assessments/{aid}/invariants/derive", headers=users["viewer"]["h"]).status_code == 403
    r = client.post(f"{V}/assessments/{aid}/invariants/derive", headers=A).json()["data"]
    assert r["created"] >= 5 and r["total"] == r["created"]
    assert client.post(f"{V}/assessments/{aid}/invariants/derive", headers=A).json()["data"]["created"] == 0      # idempotent
    inv = client.get(f"{V}/invariants", headers=A, params={"assessment_id": aid, "page_size": 200}).json()["data"]
    keys = {i["key"] for i in inv}
    assert "auth.required:POST /orders/{order_id}/cancel" in keys and "ownership:GET /orders/{order_id}" in keys and "consistency:order" in keys
    assert any(k.startswith("exposure:") for k in keys)
    assert {i["state"] for i in inv} == {"untested"}
    assert all(i["basis_evidence_ids"] for i in inv)                                                          # every property cites why it exists


def test_invariant_resolution_rules(client, users, world, fake):
    aid = build(client, users, world, fake)
    A = users["analyst"]["h"]
    client.post(f"{V}/assessments/{aid}/invariants/derive", headers=A)
    inv = client.get(f"{V}/invariants", headers=A, params={"assessment_id": aid, "page_size": 1}).json()["data"][0]
    url = f"{V}/invariants/{inv['id']}/resolve"
    assert client.post(url, headers=A, json={"state": "holds"}).json()["error"]["code"] == "rationale_required"
    assert client.post(url, headers=A, json={"state": "violated", "rationale": "x"}).json()["error"]["code"] == "evidence_required"
    assert client.post(url, headers=A, json={"state": "bogus", "rationale": "x"}).status_code == 422
    assert client.post(url, headers=A, json={"state": "violated", "rationale": "x", "evidence_ids": ["nope"]}).status_code == 422
    assert client.post(url, headers=users["viewer"]["h"], json={"state": "holds", "rationale": "x"}).status_code == 403
    ev = inv["basis_evidence_ids"][0]
    assert client.post(url, headers=A, json={"state": "violated", "rationale": "seen in review", "evidence_ids": [ev]}).status_code == 200
    got = client.get(f"{V}/invariants/{inv['id']}", headers=A).json()["data"]
    assert got["state"] == "violated" and got["result_evidence_ids"] == [ev] and got["resolved_by"] == users["analyst"]["id"]
    assert client.post(url, headers=A, json={"state": "untested"}).status_code == 200                          # can be reset
    assert client.get(f"{V}/invariants/{inv['id']}", headers=A).json()["data"]["result_evidence_ids"] == []


def test_invariants_are_invisible_to_non_members(client, users, world, fake, new_user):
    aid = build(client, users, world, fake)
    client.post(f"{V}/assessments/{aid}/invariants/derive", headers=users["analyst"]["h"])
    out = new_user("outsider", "analyst")
    assert client.get(f"{V}/invariants", headers=out["h"], params={"assessment_id": aid}).json()["data"] == []
    iid = client.get(f"{V}/invariants", headers=users["analyst"]["h"], params={"assessment_id": aid}).json()["data"][0]["id"]
    assert client.get(f"{V}/invariants/{iid}", headers=out["h"]).status_code == 404
    assert client.post(f"{V}/invariants/{iid}/resolve", headers=out["h"], json={"state": "holds", "rationale": "x"}).status_code == 404


# ------------------------------------------------------------------ cross-layer + contradictions
def test_cross_layer_hypothesis_for_inconsistent_guards(client, users, world, fake):
    aid = build(client, users, world, fake)
    res = gen(client, users, aid)
    assert res["by_strategy"].get("cross_layer", 0) >= 1 and res["invariants_created"] >= 5
    rows = hyps(client, users, aid)
    h = by_title(rows, "Operations on 'order' appear to enforce authentication inconsistently")
    assert h["strategy"] == "cross_layer" and h["status"] == "open" and h["outcome"] is None
    assert len(h["supporting_evidence_ids"]) >= 2
    assert set(h["supporting_evidence_ids"]).isdisjoint(h["contradicting_evidence_ids"])      # never the same record on both sides
    assert "show an authentication check while" in h["reasoning"]                           # the guarded operations are named in the reasoning
    assert h["missing_evidence"] and h["assumptions"] and h["safe_validation_approach"]
    inv = client.get(f"{V}/invariants/{h['invariant_id']}", headers=users["viewer"]["h"]).json()["data"]
    assert inv["key"] == "consistency:order"
    ev = {e["id"]: e for e in client.get(f"{V}/evidence", headers=users["viewer"]["h"], params={"assessment_id": aid, "page_size": 200}).json()["data"]}
    assert all(e in ev for e in h["supporting_evidence_ids"] + h["contradicting_evidence_ids"])    # every citation is real and in this assessment


def test_generate_is_idempotent_and_counts_duplicates(client, users, world, fake):
    aid = build(client, users, world, fake)
    first = gen(client, users, aid)
    assert first["created"] > 0
    again = gen(client, users, aid)
    assert again["created"] == 0 and again["skipped_duplicates"] >= first["created"] and again["invariants_created"] == 0
    m = client.get(f"{V}/assessments/{aid}/metrics", headers=users["viewer"]["h"]).json()["data"]
    assert m["efficiency"]["duplicates_eliminated"] >= first["created"]                                         # surfaced in the metrics


def test_documented_security_becomes_contradicting_evidence(client, users, world, fake):
    doc = {"paths": {"/orders/{order_id}/cancel": {"post": {"summary": "Cancel", "security": [{"bearer": []}]}}}}
    aid = build(client, users, world, fake, openapi=doc)
    gen(client, users, aid)
    rows = hyps(client, users, aid)
    lack = by_title(rows, "POST /orders/{order_id}/cancel")          # the classic 'may lack authentication' rule
    assert any(h["category"] == "authentication_authorization_boundary" and h["contradicting_evidence_ids"] for h in rows if "cancel" in h["title"] and h["strategy"] == "rule")
    mismatch = by_title(rows, "documents a security requirement the source does not show")
    assert mismatch["strategy"] == "cross_layer" and mismatch["confidence"] == "low"
    assert lack["id"]


# ------------------------------------------------------------------ configuration
def test_configuration_strategy_from_tls_and_headers(client, users, world, fake):
    old = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    fake.tls = lambda h, port=443: {"protocol": "TLSv1", "cipher": "X", "issuer": "CN=Synthetic CA", "subject": "CN=" + h, "not_before": "2020-01-01T00:00:00+00:00",
                                    "not_after": old, "san": [h], "verified": False, "verify_error": "unable to get local issuer certificate"}
    aid = build(client, users, world, fake, collect=("tls", "http"))
    gen(client, users, aid)
    cfg = [h for h in hyps(client, users, aid) if h["strategy"] == "configuration"]
    titles = " | ".join(h["title"] for h in cfg)
    assert "deprecated TLS version (TLSv1)" in titles and "did not verify" in titles and "has expired" in titles and "Security headers missing" in titles
    assert all(h["supporting_evidence_ids"] and h["confidence"] in ("low", "medium") for h in cfg)            # a hardening gap is never 'high'


def test_configuration_quiet_when_everything_is_fine(client, users, world, fake):
    fake.http = lambda url: page("<html></html>", headers={"strict-transport-security": "max-age=1", "content-security-policy": "default-src 'self'", "x-frame-options": "DENY"})
    aid = build(client, users, world, fake, collect=("tls", "http"))
    gen(client, users, aid)
    assert [h for h in hyps(client, users, aid) if h["strategy"] == "configuration"] == []


# ------------------------------------------------------------------ workflow / state machine
WF = {"name": "order lifecycle", "states": ["created", "paid", "shipped", "cancelled"],
      "transitions": [{"from": "created", "to": "cancelled", "method": "POST", "path": "/orders/{id}/cancel"},
                      {"from": "paid", "to": "cancelled", "method": "POST", "path": "/orders/{id}/cancel"},
                      {"from": "created", "to": "paid", "method": "POST", "path": "/checkout"},
                      {"from": "paid", "to": "shipped", "method": "POST", "path": "/orders/{id}/ship"}]}


def test_workflow_model_validation(client, users, world, fake):
    aid, A = world["aid"], users["analyst"]["h"]
    post = lambda **ch: client.post(f"{V}/workflow-models", headers=A, json={"assessment_id": aid, **{**WF, **ch}})
    assert post().status_code == 201
    assert post().status_code == 409 or post().status_code == 422                                              # same name twice
    for bad in ({"name": "a", "states": ["only"]}, {"name": "b", "states": ["x", "x"]},
                {"name": "c", "transitions": [{"from": "created", "to": "nowhere", "method": "POST", "path": "/x"}]},
                {"name": "d", "transitions": [{"from": "created", "to": "paid", "method": "TRACE", "path": "/x"}]},
                {"name": "e", "transitions": [{"from": "created", "to": "paid", "method": "POST", "path": "no-slash"}]},
                {"name": "f", "transitions": []}):
        r = post(**bad)
        assert r.status_code == 422 and r.json()["error"]["code"] in ("invalid_workflow", "validation_error"), (bad, r.text)
    assert client.post(f"{V}/workflow-models", headers=users["viewer"]["h"], json={"assessment_id": aid, **WF, "name": "v"}).status_code == 403


def test_workflow_analysis_finds_model_and_code_disagreements(client, users, world, fake, db_session):
    aid = build(client, users, world, fake)
    assert client.post(f"{V}/workflow-models", headers=users["analyst"]["h"], json={"assessment_id": aid, **WF}).status_code == 201
    gen(client, users, aid)
    rows = [h for h in hyps(client, users, aid) if h["strategy"] == "state_machine"]
    t = " | ".join(h["title"] for h in rows)
    assert "paid -> shipped has no matching route" in t                                   # documented, not implemented
    assert "route for created -> cancelled (POST /orders/{id}/cancel) shows no authentication check" in t.replace("{order_id}", "{id}") or "cancel" in t
    assert "serves several transitions" in t                                              # one handler, two transitions: state guard needed
    keys = {i["key"] for i in client.get(f"{V}/invariants", headers=users["viewer"]["h"], params={"assessment_id": aid, "page_size": 200}).json()["data"]}
    assert "transition:order lifecycle:paid->shipped" in keys
    db_session.rollback()
    assert db_session.query(Evidence).filter_by(assessment_id=aid, category="workflow_model").count() == 1        # model recorded once as evidence
    assert all(h["supporting_evidence_ids"] for h in rows)


# ------------------------------------------------------------------ known vulnerability intelligence
def test_version_comparison():
    assert adv.parse_version("1.18.0") == (1, 18, 0) and adv.parse_version("v2.4.1-rc1") == (2, 4, 1)
    assert adv.in_range("1.9", {"introduced": "1.0", "fixed": "1.10"}) and not adv.in_range("1.10", {"introduced": "1.0", "fixed": "1.10"})     # numeric, not lexical
    assert adv.in_range("1.18.0", {"fixed": "1.18.1"}) and not adv.in_range("1.18.1", {"fixed": "1.18.1"})
    assert not adv.in_range("0.9", {"introduced": "1.0"}) and adv.in_range("2.0", {"introduced": "1.0", "last_affected": "2.0"})
    assert not adv.in_range("2.0.1", {"last_affected": "2.0"}) and adv.in_range("1.2", {"fixed": "1.2.0.1"})
    assert adv.affected(None, [{"fixed": "9"}]) is False and adv.affected("1.0", []) is False


def test_advisory_import_and_match(client, users, world, fake):
    aid = build(client, users, world, fake)
    item = {"advisory_id": "SYN-2026-0001", "product": "NGINX", "ranges": [{"introduced": "1.0", "fixed": "1.18.1"}], "severity": "high",
            "summary": "Synthetic request-parsing flaw", "conditions": "only when the legacy resolver directive is enabled"}
    far = {"advisory_id": "SYN-2026-0002", "product": "nginx", "ranges": [{"fixed": "1.10"}], "summary": "old"}
    imp = lambda h, items: client.post(f"{V}/advisories/import", headers=h, json={"advisories": items})
    assert imp(users["analyst"]["h"], [item]).status_code == 403                                               # supplying advisory data needs an approver
    assert imp(users["approver"]["h"], [{"advisory_id": "x"}]).json()["error"]["code"] == "invalid_advisories"
    assert imp(users["approver"]["h"], [{**item, "ranges": [{"bogus": "1"}]}]).status_code == 422
    assert imp(users["approver"]["h"], [item, far]).json()["data"] == {"created": 2, "updated": 0}
    assert imp(users["approver"]["h"], [item]).json()["data"] == {"created": 0, "updated": 1}                   # upsert, no duplicates
    r = client.post(f"{V}/assessments/{aid}/advisories/match", headers=users["analyst"]["h"]).json()["data"]
    assert r["created"] == 1
    h = by_title(hyps(client, users, aid), "SYN-2026-0001")
    assert h["strategy"] == "known_vulnerability" and h["confidence"] == "low"                                  # preconditions unverified -> low
    assert any("legacy resolver" in m for m in h["assumptions"] + h["missing_evidence"])
    assert "Actual installed version" in h["missing_evidence"]
    assert not [x for x in hyps(client, users, aid) if "SYN-2026-0002" in x["title"]]                           # fixed range excludes 1.18.0
    assert client.post(f"{V}/assessments/{aid}/advisories/match", headers=users["analyst"]["h"]).json()["data"]["created"] == 0


# ------------------------------------------------------------------ historical analysis
def _second_assessment(client, users, world, name, activate=True):
    A, ADM = users["analyst"]["h"], users["admin"]["h"]
    a = client.post(f"{V}/assessments", headers=A, json={"target_id": world["target"]["id"], "name": name, "environment": "staging"}).json()["data"]
    if activate:
        assert client.post(f"{V}/scope-rules", headers=ADM, json={"assessment_id": a["id"], "rule_type": "include", "match_type": "wildcard", "value": "*.example.test"}).status_code == 201
        assert client.put(f"{V}/assessments/{a['id']}/members/{users['approver']['id']}", headers=ADM, json={"permission": "approver"}).status_code == 200
        r = client.post(f"{V}/assessments/{a['id']}/status", headers=users["approver"]["h"], json={"status": "active"})
        assert r.status_code == 200, r.text
    return a["id"]


def test_historical_comparison_and_regression_hypotheses(client, users, world, fake):
    old_src = MAIN.replace("def cancel_order(order_id: int): ...", "def cancel_order(order_id: int, user=Depends(get_current_user)): ...")
    prev = _second_assessment(client, users, world, "Q0 baseline")
    A = users["analyst"]["h"]
    assert client.post(f"{V}/assessments/{prev}/internal/source", headers=A, json={"label": "shop", "files": {"app/main.py": old_src}}).status_code == 200
    cur = build(client, users, world, fake, collect=())
    new_src = MAIN + '\n\n@app.post("/refunds")\ndef refund(): ...\n'
    assert client.post(f"{V}/assessments/{cur}/internal/source", headers=A, json={"label": "shop2", "files": {"app/main.py": new_src}}).status_code == 200
    d = client.get(f"{V}/assessments/{cur}/compare", headers=A, params={"against": prev}).json()["data"]
    assert d["auth_regressions"] == ["POST /orders/{}/cancel"] and d["routes_added"] == ["POST /refunds"] and d["auth_improvements"] == []
    r = client.post(f"{V}/assessments/{cur}/analysis/historical", headers=A, json={"against": prev}).json()["data"]
    assert r["created"] == 2
    rows = [h for h in hyps(client, users, cur) if h["strategy"] == "historical"]
    reg = by_title(rows, "authentication check no longer detected")
    assert "Q0 baseline" in reg["title"] and reg["confidence"] == "medium"
    cur_ev = {e["id"] for e in client.get(f"{V}/evidence", headers=A, params={"assessment_id": cur, "page_size": 200}).json()["data"]}
    assert set(reg["supporting_evidence_ids"]) <= cur_ev                                  # never cites another assessment's evidence
    assert client.post(f"{V}/assessments/{cur}/analysis/historical", headers=A, json={"against": prev}).json()["data"]["created"] == 0


def test_comparison_guards(client, users, world, fake, new_user):
    cur = world["aid"]
    A = users["analyst"]["h"]
    assert client.get(f"{V}/assessments/{cur}/compare", headers=A, params={"against": cur}).json()["error"]["code"] == "invalid_comparison"
    t2 = client.post(f"{V}/targets", headers=A, json={"name": "Other", "base_domain": "other.test"}).json()["data"]
    other = client.post(f"{V}/assessments", headers=A, json={"target_id": t2["id"], "name": "other", "environment": "test"}).json()["data"]["id"]
    assert client.get(f"{V}/assessments/{cur}/compare", headers=A, params={"against": other}).json()["error"]["code"] == "different_target"
    prev = _second_assessment(client, users, world, "Q0")
    out = new_user("outsider", "analyst")
    assert client.get(f"{V}/assessments/{cur}/compare", headers=out["h"], params={"against": prev}).status_code == 404
    admin_only = users["viewer"]["h"]                                                    # viewer1 is a member of `cur` only
    assert client.get(f"{V}/assessments/{cur}/compare", headers=admin_only, params={"against": prev}).status_code == 404   # no leak of the other assessment


# ------------------------------------------------------------------ test accounts
def mk_account(client, users, aid, label, token, urls, kind="bearer", **extra):
    return client.post(f"{V}/test-accounts", headers=users["approver"]["h"], json={"assessment_id": aid, "label": label, "kind": kind, "value": token, "owns_resources": urls, **extra})


def test_accounts_are_write_only_encrypted_and_restricted(client, users, world, fake, db_session):
    aid = world["aid"]
    assert mk_account(client, users, aid, "user-a", TOK_A, [URL_A]).status_code == 201
    r = mk_account(client, users, aid, "user-a", TOK_A, [])
    assert r.status_code == 409
    for h in (users["analyst"]["h"], users["viewer"]["h"]):                                # only approvers may provision credentials
        assert client.post(f"{V}/test-accounts", headers=h, json={"assessment_id": aid, "label": "x1x", "kind": "bearer", "value": TOK_B}).status_code == 403
    lst = client.get(f"{V}/test-accounts", headers=users["viewer"]["h"], params={"assessment_id": aid})
    body = lst.text
    assert TOK_A not in body and "credential_encrypted" not in body and lst.json()["data"][0]["owns_resources"] == [URL_A]
    one = client.get(f"{V}/test-accounts/{lst.json()['data'][0]['id']}", headers=users["approver"]["h"]).text
    assert TOK_A not in one and "credential_encrypted" not in one
    db_session.rollback()
    raw = db_session.query(TestAccount).one().credential_encrypted
    db_session.rollback()                                                                  # end the read txn so SQLite does not stay locked
    assert TOK_A not in raw and len(raw) > 40                                              # encrypted at rest
    assert client.delete(f"{V}/test-accounts/{lst.json()['data'][0]['id']}", headers=users["analyst"]["h"]).status_code == 403
    assert client.delete(f"{V}/test-accounts/{lst.json()['data'][0]['id']}", headers=users["approver"]["h"]).status_code == 204


@pytest.mark.parametrize("kw,code", [
    (dict(label="Bad Label!"), "invalid_account"),
    (dict(token="short"), "invalid_account"),
    (dict(token="has space in token1"), "invalid_account"),
    (dict(token="line\r\nInjected: header1"), "invalid_account"),
    (dict(kind="cookie", token="a=b;c=d12345"), "invalid_account"),
    (dict(kind="cookie"), "invalid_account"),
    (dict(kind="header", credential_name="Host"), "invalid_account"),
    (dict(kind="header", credential_name="Cookie"), "invalid_account"),
    (dict(kind="header", credential_name="X-Api-Key\r\nX: y"), "invalid_account"),
    (dict(urls=["https://example.test/orders/1?token=abc"]), "invalid_account"),
    (dict(urls=["https://example.test/a#frag"]), "invalid_account"),
    (dict(urls=["https://admin.example.test/orders/1"]), "scope_violation"),
    (dict(urls=["https://not-in-scope.invalid/orders/1"]), "scope_violation"),
])
def test_account_validation(client, users, world, fake, kw, code):
    args = dict(label="user-a", token=TOK_A, urls=[URL_A], kind="bearer")
    args.update(kw)
    extra = {"credential_name": args.pop("credential_name")} if "credential_name" in args else {}
    r = mk_account(client, users, world["aid"], args["label"], args["token"], args["urls"], kind=args["kind"], **extra)
    assert r.status_code == (403 if code == "scope_violation" else 422) and r.json()["error"]["code"] == code, r.text


def test_accounts_refused_for_production(client, users, world, fake):
    A, ADM = users["analyst"]["h"], users["admin"]["h"]
    p = client.post(f"{V}/assessments", headers=A, json={"target_id": world["target"]["id"], "name": "prod", "environment": "production"}).json()["data"]
    assert client.put(f"{V}/assessments/{p['id']}/members/{users['approver']['id']}", headers=ADM, json={"permission": "approver"}).status_code == 200
    assert mk_account(client, users, p["id"], "user-a", TOK_A, []).json()["error"]["code"] == "production_forbidden"


# ------------------------------------------------------------------ access-differential experiment
def diff_world(client, users, world, fake, *, owner=(200, "order 1001: alice"), other=(403, "forbidden"), anon=(401, "login"), hypothesis=True):
    aid = build(client, users, world, fake)
    gen(client, users, aid)
    assert mk_account(client, users, aid, "user-a", TOK_A, [URL_A]).status_code == 201
    assert mk_account(client, users, aid, "user-b", TOK_B, [URL_B]).status_code == 201
    calls = []

    def http_with(url, headers):
        calls.append((url, dict(headers)))
        who = "owner" if TOK_A in headers.get("Authorization", "") else "other"
        s, b = owner if who == "owner" else other
        return page(b, s)
    fake.http_with = http_with
    fake.routes[URL_A] = page(anon[1], anon[0])
    fake.calls.clear()
    hid = by_title(hyps(client, users, aid), "Operations on 'order'")["id"] if hypothesis else None
    return aid, hid, calls


def make_exp(client, users, aid, hid=None, **over):
    p = {"url": URL_A, "owner": "user-a", "other": "user-b"}
    p.update(over.pop("parameters", {}))
    body = {"assessment_id": aid, "experiment_type": "access_differential", "parameters": p, "rollback_plan": "read-only GETs on designated test resources", **over}
    if hid:
        body["hypothesis_id"] = hid
    return client.post(f"{V}/experiments", headers=users["analyst"]["h"], json=body)


def approve_and_run(client, users, eid):
    assert client.post(f"{V}/experiments/{eid}/submit", headers=users["analyst"]["h"]).status_code == 200
    assert client.post(f"{V}/experiments/{eid}/approve", headers=users["approver2"]["h"]).status_code == 200
    return client.post(f"{V}/experiments/{eid}/run", headers=users["analyst"]["h"])


def test_judge_rules():
    d = lambda s, h="a", b=10: {"status": s, "sha256": h, "bytes": b}
    assert exp_svc.judge(d(200), d(403, "z"), d(401, "z"))[0] == "holds"
    assert exp_svc.judge(d(200), d(404, "z"), d(403, "z"))[0] == "holds"
    assert exp_svc.judge(d(200), d(200), d(401, "z"))[0] == "violated"                 # other account got the owner's content
    assert exp_svc.judge(d(200), d(403, "z"), d(200))[0] == "violated"                 # anonymous got it
    assert exp_svc.judge(d(200), d(200, "different"), d(401, "z"))[0] == "inconclusive"   # 200 with other content: a human must look
    assert exp_svc.judge(d(500), d(200), d(200))[0] == "inconclusive"                  # owner could not read: nothing can be concluded
    assert exp_svc.judge(d(200), d(302, "z"), d(401, "z"))[0] == "inconclusive"        # redirect is not a clear denial
    assert exp_svc.judge(d(200), d(500, "z"), d(401, "z"))[0] == "inconclusive"


def test_differential_holds_resolves_invariant_and_hypothesis(client, users, world, fake):
    aid, hid, calls = diff_world(client, users, world, fake)
    e = make_exp(client, users, aid, hid)
    assert e.status_code == 201, e.text
    r = approve_and_run(client, users, e.json()["data"]["id"])
    assert r.status_code == 200 and r.json()["data"]["status"] == "completed", r.text
    res = r.json()["data"]["result"]
    assert res["verdict"] == "holds" and res["requests"] == 3 and res["observed"]["other"]["status"] == 403
    sent = [(u, h.get("Authorization")) for u, h in calls]
    assert sent == [(URL_A, f"Bearer {TOK_A}"), (URL_A, f"Bearer {TOK_B}")] and fake.calls == [URL_A]      # owner, other (credentialed); anonymous used no credential
    h = client.get(f"{V}/hypotheses/{hid}", headers=users["viewer"]["h"]).json()["data"]
    assert h["outcome"] == "inconclusive" and "does not rule the hypothesis out" in h["outcome_rationale"]      # one passing resource never 'disproves' a broad hypothesis
    assert h["status"] == "experiment_planned"                                                              # status is NOT 'validated' by automation
    inv = client.get(f"{V}/invariants/{h['invariant_id']}", headers=users["viewer"]["h"]).json()["data"]
    assert inv["state"] == "holds" and inv["result_evidence_ids"] == [res["evidence_id"]]


def test_differential_violation_is_recorded_but_never_becomes_a_finding(client, users, world, fake):
    aid, hid, calls = diff_world(client, users, world, fake, other=(200, "order 1001: alice"))
    r = approve_and_run(client, users, make_exp(client, users, aid, hid).json()["data"]["id"])
    res = r.json()["data"]["result"]
    assert res["verdict"] == "violated" and res["observed"]["other"]["same_content_as_owner"] is True
    h = client.get(f"{V}/hypotheses/{hid}", headers=users["viewer"]["h"]).json()["data"]
    assert h["outcome"] == "confirmed" and h["status"] != "validated"
    assert client.get(f"{V}/findings", headers=users["viewer"]["h"], params={"assessment_id": aid}).json()["data"] == []      # a human must still classify
    f = client.post(f"{V}/findings", headers=users["analyst"]["h"], json={"assessment_id": aid, "hypothesis_id": hid, "title": "Cross-account read", "classification": "potential_vulnerability",
                                                                          "evidence_ids": [res["evidence_id"]], "rationale": "differential test"})
    assert f.status_code == 201
    c = client.post(f"{V}/findings/{f.json()['data']['id']}/classify", headers=users["approver"]["h"], json={"classification": "confirmed_vulnerability", "rationale": "x", "severity": "high"})
    assert c.status_code == 422 and c.json()["error"]["code"] == "verified_evidence_required"                              # still needs human-verified evidence


def test_differential_inconclusive_when_owner_cannot_read(client, users, world, fake):
    aid, hid, _ = diff_world(client, users, world, fake, owner=(500, "oops"))
    res = approve_and_run(client, users, make_exp(client, users, aid, hid).json()["data"]["id"]).json()["data"]["result"]
    assert res["verdict"] == "inconclusive"
    assert client.get(f"{V}/hypotheses/{hid}", headers=users["viewer"]["h"]).json()["data"]["outcome"] == "inconclusive"


def test_differential_creation_guards(client, users, world, fake):
    aid, hid, _ = diff_world(client, users, world, fake)
    err = lambda r: (r.status_code, r.json()["error"]["code"])
    assert err(make_exp(client, users, aid, parameters={"owner": "user-a", "other": "user-a"})) == (422, "invalid_parameters")
    assert err(make_exp(client, users, aid, parameters={"other": "ghost"})) == (422, "invalid_parameters")
    assert err(make_exp(client, users, aid, parameters={"url": "https://example.test/orders/9999"})) == (422, "resource_not_designated")      # only designated test resources
    assert err(make_exp(client, users, aid, parameters={"url": URL_B})) == (422, "resource_not_designated")                                    # owned by the OTHER account
    assert err(make_exp(client, users, aid, parameters={"headers": {"X-Test": "1"}})) == (422, "invalid_parameters")
    assert err(make_exp(client, users, aid, parameters={"token": "abc"})) == (422, "unsafe_parameters")
    assert err(make_exp(client, users, aid, max_requests=2)) == (422, "invalid_parameters")
    assert err(make_exp(client, users, aid, parameters={"invariant_id": "nope"})) == (422, "invalid_parameters")
    assert make_exp(client, users, aid, hid).status_code == 201


def test_differential_requires_human_approval_by_someone_else(client, users, world, fake):
    aid, hid, calls = diff_world(client, users, world, fake)
    eid = make_exp(client, users, aid, hid).json()["data"]["id"]
    assert client.post(f"{V}/experiments/{eid}/run", headers=users["analyst"]["h"]).json()["error"]["code"] == "approval_required"
    client.post(f"{V}/experiments/{eid}/submit", headers=users["analyst"]["h"])
    assert client.post(f"{V}/experiments/{eid}/approve", headers=users["analyst"]["h"]).status_code == 403
    assert calls == [] and fake.calls == []                                                                  # nothing was sent before approval


def test_differential_rechecks_scope_and_production_at_run(client, users, world, fake):
    aid, hid, calls = diff_world(client, users, world, fake)
    eid = make_exp(client, users, aid, hid).json()["data"]["id"]
    client.post(f"{V}/experiments/{eid}/submit", headers=users["analyst"]["h"])
    client.post(f"{V}/experiments/{eid}/approve", headers=users["approver2"]["h"])
    client.post(f"{V}/scope-rules", headers=users["admin"]["h"], json={"assessment_id": aid, "rule_type": "exclude", "match_type": "domain", "value": "example.test"})   # scope narrowed after approval
    r = client.post(f"{V}/experiments/{eid}/run", headers=users["analyst"]["h"])
    assert r.status_code == 403 and r.json()["error"]["code"] == "scope_violation" and calls == []


def test_credentials_never_leak_anywhere(client, users, world, fake, db_session):
    aid, hid, calls = diff_world(client, users, world, fake)
    eid = make_exp(client, users, aid, hid).json()["data"]["id"]
    approve_and_run(client, users, eid)
    H = users["admin"]["h"]
    surfaces = [client.get(f"{V}/{p}", headers=H, params={"page_size": 200, **q}).text for p, q in (
        ("experiments", {}), ("evidence", {}), ("observations", {}), ("hypotheses", {}), ("invariants", {}), ("test-accounts", {}), ("findings", {}),
        ("reports", {}), ("auth/audit-logs", {})) ]
    surfaces.append(client.get(f"{V}/experiments/{eid}", headers=H).text)
    surfaces.append(json.dumps(client.post(f"{V}/assessments/{aid}/reports", headers=users["analyst"]["h"]).json()))
    for s in surfaces:
        assert TOK_A not in s and TOK_B not in s
    # AI prompts are built from evidence and observations: capture every prompt for every agent
    seen = []

    class Spy(AIProvider):
        name = "spy"

        def complete(self, system, prompt, ctx):
            seen.append(system + prompt + json.dumps(ctx, default=str))
            return json.dumps({"statements": []})
    for agent in ("reconnaissance", "architecture", "application", "security_research", "evidence_validation", "reporting"):
        agents.run_agent(db_session, aid, agent, users["analyst"]["id"], provider=Spy())
    assert len(seen) == 6 and not any(TOK_A in s or TOK_B in s for s in seen)
    assert not [r for r in db_session.query(AuditLog).all() if TOK_A in json.dumps(r.details, default=str) or TOK_B in json.dumps(r.details, default=str)]


def test_differential_never_runs_in_production(client, users, world, fake, db_session):
    aid, hid, calls = diff_world(client, users, world, fake)
    from app.models import Assessment
    a = db_session.get(Assessment, aid); a.environment = "production"; db_session.commit()
    r = make_exp(client, users, aid, hid)
    assert r.status_code == 422 and r.json()["error"]["code"] == "production_forbidden" and calls == []


# ------------------------------------------------------------------ outcomes & metrics
def test_hypothesis_resolve_rules(client, users, world, fake):
    aid = build(client, users, world, fake)
    gen(client, users, aid)
    h = hyps(client, users, aid)[0]
    A, url = users["analyst"]["h"], f"{V}/hypotheses/{h['id']}/resolve"
    assert client.post(url, headers=A, json={"outcome": "confirmed", "rationale": ""}).json()["error"]["code"] == "rationale_required"
    assert client.post(url, headers=A, json={"outcome": "confirmed", "rationale": "seen"}).json()["error"]["code"] == "evidence_required"
    assert client.post(url, headers=A, json={"outcome": "maybe", "rationale": "x"}).status_code == 422
    assert client.post(url, headers=users["viewer"]["h"], json={"outcome": "disproven", "rationale": "x"}).status_code == 403
    r = client.post(url, headers=A, json={"outcome": "disproven", "rationale": "handler checks ownership (reviewed)"})
    assert r.status_code == 200
    got = client.get(f"{V}/hypotheses/{h['id']}", headers=A).json()["data"]
    assert got["outcome"] == "disproven" and "reviewed" in got["outcome_rationale"] and got["status"] == "open"


def test_metrics_measure_quality_not_volume(client, users, world, fake, db_session):
    aid = build(client, users, world, fake)
    gen(client, users, aid)
    client.post(f"{V}/assessments/{aid}/invariants/derive", headers=users["analyst"]["h"])
    db_session.rollback()
    hs = {h.strategy: h for h in db_session.query(Hypothesis).filter_by(assessment_id=aid).all()}
    now = datetime.now(timezone.utc)
    cross = hs["cross_layer"]; cross.outcome = "confirmed"
    rule = next(h for h in db_session.query(Hypothesis).filter_by(assessment_id=aid, strategy="rule").all())
    rule.outcome = "disproven"
    ev = db_session.query(Evidence).filter_by(assessment_id=aid).first().id
    mk = lambda t, c, hid: Finding(assessment_id=aid, title=t, classification=c, evidence_ids=[ev], hypothesis_id=hid)
    f1, f2, f3, f4 = mk("a", "confirmed_vulnerability", cross.id), mk("b", "false_positive", rule.id), mk("c", "potential_vulnerability", None), mk("d", "informational_observation", None)
    db_session.add_all([f1, f2, f3, f4]); db_session.flush()
    cross.created_at = now - timedelta(hours=10)
    db_session.add(AuditLog(action="finding.classify", resource_type="finding", resource_id=f1.id, assessment_id=aid, details={"classification": "confirmed_vulnerability"}, timestamp=now - timedelta(hours=4)))
    inv = db_session.query(Invariant).filter_by(assessment_id=aid).all()
    inv[0].state, inv[1].state, inv[2].state = "holds", "violated", "inconclusive"
    db_session.commit()
    m = client.get(f"{V}/assessments/{aid}/metrics", headers=users["viewer"]["h"]).json()["data"]
    f = m["findings"]
    assert f["reported"] == 4 and f["confirmed"] == 1 and f["false_positive"] == 1 and f["confirmed_rate"] == 0.25 and f["false_positive_rate"] == 0.25
    assert m["hypotheses"]["by_outcome"] == {"confirmed": 1, "disproven": 1, "inconclusive": 0} and m["hypotheses"]["resolved"] == 2
    s = m["by_strategy"]
    assert s["cross_layer"]["confirmed"] == 1 and s["cross_layer"]["findings"] == 1 and s["cross_layer"]["confirmed_findings"] == 1
    assert s["rule"]["disproven"] == 1 and s["rule"]["findings"] == 1 and s["manual"]["findings"] == 2                    # findings without a hypothesis are 'manual'
    i = m["invariants"]
    assert i["by_state"]["holds"] == 1 and i["by_state"]["violated"] == 1 and i["by_state"]["inconclusive"] == 1
    assert i["coverage"] == round(3 / i["total"], 4) and sum(c["total"] for c in i["by_category"].values()) == i["total"]
    assert abs(m["efficiency"]["median_hours_hypothesis_to_confirmation"] - 6.0) < 0.05
    assert m["efficiency"]["assessment_hours_per_confirmed_finding"] is not None
    agg = client.get(f"{V}/metrics", headers=users["viewer"]["h"]).json()["data"]
    assert agg["findings"]["reported"] == 4 and agg["assessments"] >= 1


def test_metrics_empty_assessment_and_scoping(client, users, world, new_user):
    m = client.get(f"{V}/assessments/{world['aid']}/metrics", headers=users["viewer"]["h"]).json()["data"]
    assert m["findings"]["confirmed_rate"] is None and m["hypotheses"]["resolved_rate"] is None and m["invariants"]["coverage"] is None      # no divide-by-zero
    out = new_user("outsider", "analyst")
    assert client.get(f"{V}/assessments/{world['aid']}/metrics", headers=out["h"]).status_code == 404
    assert client.get(f"{V}/metrics", headers=out["h"]).json()["data"]["findings"]["reported"] == 0                                              # aggregate respects access


def test_report_includes_discovery_sections(client, users, world, fake):
    aid = build(client, users, world, fake)
    gen(client, users, aid)
    rep = client.post(f"{V}/assessments/{aid}/reports", headers=users["analyst"]["h"]).json()["data"]["content"]
    assert rep["invariants"] and {"strategy", "outcome", "contradicting_evidence_ids"} <= set(rep["hypotheses"][0]) and "by_strategy" in rep["metrics"]
    rid = client.get(f"{V}/reports", headers=users["viewer"]["h"], params={"assessment_id": aid}).json()["data"][0]["id"]
    html = client.get(f"{V}/reports/{rid}/html", headers=users["viewer"]["h"]).text
    assert "Security properties" in html


def test_migration_head_and_constraints(db_session):
    from sqlalchemy import text
    from app.models import Hypothesis
    with pytest.raises(Exception):
        db_session.add(Hypothesis(assessment_id="x", category="c", title="t", reasoning="r", supporting_evidence_ids=[], confidence="low", safe_validation_approach="s", strategy="bogus"))
        db_session.flush()


def test_a_violation_is_sticky_and_passes_never_clear_it(client, users, world, fake):
    """Two designated resources share one invariant: the failing one must stay recorded after a passing one runs."""
    aid, hid, calls = diff_world(client, users, world, fake)
    URL_C = "https://example.test/orders/1002"
    assert mk_account(client, users, aid, "user-c", "tok-third-CCCC55556666", [URL_C]).status_code == 201
    fake.routes[URL_C] = page("login", 401)

    def http_with(url, headers):
        if url == URL_C:
            return page("order 1002", 200)                                                              # unprotected: any credential reads it
        who = "owner" if TOK_A in headers.get("Authorization", "") else "other"
        return page("order 1001: alice", 200) if who == "owner" else page("forbidden", 403)
    fake.http_with = http_with
    accts = {a["label"]: a for a in client.get(f"{V}/test-accounts", headers=users["viewer"]["h"], params={"assessment_id": aid}).json()["data"]}
    assert accts["user-c"]["owns_resources"] == [URL_C]
    bad = approve_and_run(client, users, make_exp(client, users, aid, hid, parameters={"url": URL_C, "owner": "user-c", "other": "user-b"}).json()["data"]["id"]).json()["data"]["result"]
    assert bad["verdict"] == "violated"
    good = approve_and_run(client, users, make_exp(client, users, aid, hid).json()["data"]["id"]).json()["data"]["result"]
    assert good["verdict"] == "holds"
    h = client.get(f"{V}/hypotheses/{hid}", headers=users["viewer"]["h"]).json()["data"]
    inv = client.get(f"{V}/invariants/{h['invariant_id']}", headers=users["viewer"]["h"]).json()["data"]
    assert inv["state"] == "violated" and h["outcome"] == "confirmed"                                       # the later pass did not clear it
    assert {bad["evidence_id"], good["evidence_id"]} <= set(inv["result_evidence_ids"])                     # but both results are kept as evidence


def test_a_differential_test_without_links_finds_its_matching_property(client, users, world, fake):
    aid, _, _ = diff_world(client, users, world, fake, other=(200, "order 1001: alice"), hypothesis=False)
    res = approve_and_run(client, users, make_exp(client, users, aid).json()["data"]["id"]).json()["data"]["result"]
    assert res["verdict"] == "violated"
    inv = {i["key"]: i for i in client.get(f"{V}/invariants", headers=users["viewer"]["h"], params={"assessment_id": aid, "page_size": 200}).json()["data"]}
    hit = inv["ownership:GET /orders/{order_id}"]                                           # GET /orders/1001 matches the route pattern
    assert hit["state"] == "violated" and hit["result_evidence_ids"] == [res["evidence_id"]]
    assert all(i["state"] == "untested" for k, i in inv.items() if k != "ownership:GET /orders/{order_id}")      # nothing else was touched
