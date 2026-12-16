"""State-machine analysis. An analyst supplies the documented workflow (states + permitted transitions, each tied to a route);
ATLAS compares it with the routes found in source and records where model and implementation disagree.
Nothing here sends a request: it only reads evidence."""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.models import ApplicationRoute, WorkflowModel
from app.services import normalize

PARAM = re.compile(r"\{\w+\}|:\w+|<[\w:]+>")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


def create(db: Session, d: dict, user) -> WorkflowModel:
    states = [str(s).strip() for s in d["states"]]
    if not (2 <= len(states) <= 50) or len(set(states)) != len(states) or any(not s or len(s) > 60 for s in states):
        raise ApiError(422, "invalid_workflow", "states must be 2-50 distinct names of up to 60 characters")
    trs = d["transitions"]
    if not trs or len(trs) > 200:
        raise ApiError(422, "invalid_workflow", "transitions must contain 1-200 entries")
    clean = []
    for t in trs:
        f, to, m, p = str(t.get("from", "")), str(t.get("to", "")), str(t.get("method", "")).upper(), str(t.get("path", ""))
        if f not in states or to not in states:
            raise ApiError(422, "invalid_workflow", f"transition {f!r} -> {to!r} uses a state that is not in 'states'")
        if m not in METHODS or not p.startswith("/") or len(p) > 300 or "?" in p:
            raise ApiError(422, "invalid_workflow", "each transition needs method (GET/POST/PUT/PATCH/DELETE) and a path starting with '/'")
        clean.append({"from": f, "to": to, "method": m, "path": p})
    d = {**d, "states": states, "transitions": clean, "created_by": user.id}
    wm = WorkflowModel(**d)
    db.add(wm)
    db.flush()
    _evidence_id(db, wm)
    return wm


def _evidence_id(db: Session, wm: WorkflowModel) -> str:
    ob = normalize.record(db, assessment_id=wm.assessment_id, asset_id=None, category="workflow_model", source="manual",
                          reference=f"workflow:{wm.name}", confidence="medium",
                          description=f"Analyst-supplied workflow model '{wm.name}': {len(wm.states)} states, {len(wm.transitions)} transitions",
                          payload={"name": wm.name, "states": wm.states, "transitions": wm.transitions})
    return ob.evidence_id


def candidates(db: Session, aid: str) -> list[dict]:
    from app.services.hypotheses import _h
    from app.services.strategies import _upsert_invariant
    models = db.scalars(select(WorkflowModel).where(WorkflowModel.assessment_id == aid)).all()
    if not models:
        return []
    routes = {}
    for r in db.scalars(select(ApplicationRoute).where(ApplicationRoute.assessment_id == aid)).all():
        routes[(r.method, PARAM.sub("{}", r.path))] = r
    out = []
    for wm in models:
        ev = _evidence_id(db, wm)
        by_route: dict[tuple, list[dict]] = {}
        for t in wm.transitions:
            key = f"transition:{wm.name}:{t['from']}->{t['to']}"
            r = routes.get((t["method"], PARAM.sub("{}", t["path"])))
            _upsert_invariant(db, aid, key, f"In workflow '{wm.name}', '{t['to']}' is only entered from '{t['from']}', through {t['method']} {t['path']}, by an authorized caller.",
                              "state_machine", t["path"], [ev] + ([r.evidence_id] if r else []), origin="workflow_model")
            by_route.setdefault((t["method"], PARAM.sub("{}", t["path"])), []).append(t)
            if r is None:
                out.append(_h("application_state_transitions", f"Workflow '{wm.name}': transition {t['from']} -> {t['to']} has no matching route in the analysed code",
                              f"The documented transition uses {t['method']} {t['path']}, which static analysis did not find. Either it is implemented elsewhere or the model and the code disagree.",
                              [ev], ["The analysed source is complete"], ["Where the transition is implemented"], "low",
                              "Ask the owner where this transition is implemented; a documentation review is enough.", strategy="state_machine", inv=key))
            elif r.auth_required is not True:
                out.append(_h("authentication_authorization_boundary", f"Workflow '{wm.name}': route for {t['from']} -> {t['to']} ({t['method']} {t['path']}) shows no authentication check",
                              "A route that moves a record between states should only run for an authorized caller. Static analysis found no check near it; middleware may still apply one.",
                              [r.evidence_id, ev], ["No global middleware authenticates this route"], ["Middleware/gateway policy", "Runtime behaviour in a test environment"],
                              "medium" if t["method"] in ("POST", "PUT", "PATCH", "DELETE") else "low",
                              "Review middleware, then plan an approved unauthenticated status check in staging.", strategy="state_machine", inv=key))
        for (m, p), ts in by_route.items():
            if len({t["from"] for t in ts}) > 1 and (m, p) in routes:
                steps = ", ".join(f"{t['from']}->{t['to']}" for t in ts)
                out.append(_h("application_state_transitions", f"Workflow '{wm.name}': {m} {routes[(m, p)].path} serves several transitions ({steps})",
                              "One route handles more than one transition, so the handler itself must check the current state. If it relies on the client sending the right request, transitions can be requested out of order.",
                              [routes[(m, p)].evidence_id, ev], ["The handler is the only place the current state is checked"], ["Handler source", "Server-side state guard"], "low",
                              "Review the handler's guard; then plan an approved test with a synthetic record in staging.", strategy="state_machine",
                              inv=f"transition:{wm.name}:{ts[0]['from']}->{ts[0]['to']}"))
    return out
