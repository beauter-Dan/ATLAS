"""Discovery strategies: invariants, outcomes, advisories, history, metrics."""
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import enums as E
from app.core.deps import require_role
from app.core.errors import ApiError
from app.db.session import get_db
from app.models import Assessment, Hypothesis, Invariant, User
from app.services import access, advisories as adv_svc, history, hypotheses as hyp_svc, metrics, normalize, strategies
from app.services.audit import audit

router = APIRouter(tags=["discovery"])
Viewer, Analyst, Approver = require_role("viewer"), require_role("analyst"), require_role("approver")


class Data(BaseModel):
    data: Any


@router.post("/assessments/{aid}/invariants/derive", response_model=Data, operation_id="derive_invariants")
def derive(aid: str, db: Session = Depends(get_db), user: User = Depends(Analyst)):
    access.require(db, user, aid, "analyst")
    n = strategies.derive_invariants(db, aid)
    audit(db, actor_id=user.id, action="invariants.derive", resource_type="assessment", resource_id=aid, assessment_id=aid, details={"created": n})
    db.commit()
    total = len(db.scalars(select(Invariant.id).where(Invariant.assessment_id == aid)).all())
    return {"data": {"created": n, "total": total}}


class ResolveInvariant(BaseModel):
    state: str
    rationale: str = Field(default="", max_length=4000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)


@router.post("/invariants/{iid}/resolve", response_model=Data, operation_id="resolve_invariant")
def resolve_invariant(iid: str, body: ResolveInvariant, db: Session = Depends(get_db), user: User = Depends(Analyst)):
    inv = db.get(Invariant, iid, with_for_update=True)
    if not inv:
        raise ApiError(404, "not_found", "Invariant not found")
    access.require(db, user, inv.assessment_id, "analyst")
    if body.state not in E.INVARIANT_STATES:
        raise ApiError(422, "invalid_value", f"state must be one of {E.INVARIANT_STATES}")
    if body.state != "untested" and not body.rationale.strip():
        raise ApiError(422, "rationale_required", "Enter a rationale for this result")
    if body.state == "violated" and not body.evidence_ids:
        raise ApiError(422, "evidence_required", "Recording a violation needs at least one evidence reference")
    if body.evidence_ids:
        normalize.require_evidence(db, inv.assessment_id, body.evidence_ids)
    prev = inv.state
    inv.state, inv.rationale = body.state, body.rationale.strip()
    inv.result_evidence_ids = sorted({*(inv.result_evidence_ids or []), *body.evidence_ids}) if body.state != "untested" else []
    inv.resolved_by, inv.resolved_at = (user.id, __import__("datetime").datetime.now(__import__("datetime").timezone.utc)) if body.state != "untested" else (None, None)
    audit(db, actor_id=user.id, action="invariant.resolve", resource_type="invariant", resource_id=inv.id, assessment_id=inv.assessment_id, details={"from": prev, "to": body.state})
    db.commit()
    return {"data": {"id": inv.id, "state": inv.state}}


class ResolveHypothesis(BaseModel):
    outcome: str
    rationale: str = Field(max_length=4000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)


@router.post("/hypotheses/{hid}/resolve", response_model=Data, operation_id="resolve_hypothesis")
def resolve_hypothesis(hid: str, body: ResolveHypothesis, db: Session = Depends(get_db), user: User = Depends(Analyst)):
    h = db.get(Hypothesis, hid, with_for_update=True)
    if not h:
        raise ApiError(404, "not_found", "Hypothesis not found")
    access.require(db, user, h.assessment_id, "analyst")
    if body.outcome not in E.OUTCOMES:
        raise ApiError(422, "invalid_value", f"outcome must be one of {E.OUTCOMES}")
    if not body.rationale.strip():
        raise ApiError(422, "rationale_required", "Enter a rationale for this outcome")
    if body.outcome == "confirmed" and not body.evidence_ids:
        raise ApiError(422, "evidence_required", "A confirmed outcome needs at least one evidence reference")
    if body.evidence_ids:
        normalize.require_evidence(db, h.assessment_id, body.evidence_ids)
    h.outcome = body.outcome
    h.outcome_rationale = body.rationale.strip() + (f" [evidence: {', '.join(body.evidence_ids)}]" if body.evidence_ids else "")
    audit(db, actor_id=user.id, action="hypothesis.resolve", resource_type="hypothesis", resource_id=h.id, assessment_id=h.assessment_id, details={"outcome": body.outcome})
    db.commit()
    return {"data": {"id": h.id, "outcome": h.outcome, "note": "Only a human-classified finding validates a hypothesis; the outcome records what testing showed."}}


class ImportAdvisories(BaseModel):
    advisories: list[dict] = Field(max_length=1000)


@router.post("/advisories/import", response_model=Data, operation_id="import_advisories")
def import_advisories(body: ImportAdvisories, db: Session = Depends(get_db), user: User = Depends(Approver)):
    res = adv_svc.import_items(db, body.advisories, user)
    audit(db, actor_id=user.id, action="advisories.import", resource_type="advisory", details=res)
    db.commit()
    return {"data": res}


@router.post("/assessments/{aid}/advisories/match", response_model=Data, operation_id="match_advisories")
def match_advisories(aid: str, db: Session = Depends(get_db), user: User = Depends(Analyst)):
    access.require(db, user, aid, "analyst")
    created, dup = hyp_svc.persist(db, aid, adv_svc.candidates(db, aid))
    audit(db, actor_id=user.id, action="advisories.match", resource_type="assessment", resource_id=aid, assessment_id=aid, details={"created": len(created), "skipped_duplicates": dup})
    db.commit()
    return {"data": {"created": len(created), "ids": [h.id for h in created], "skipped_duplicates": dup}}


@router.get("/assessments/{aid}/compare", response_model=Data, operation_id="compare_assessments")
def compare(aid: str, against: str = Query(max_length=36), db: Session = Depends(get_db), user: User = Depends(Viewer)):
    access.require(db, user, aid, "viewer")
    access.require(db, user, against, "viewer")
    return {"data": history.compare(db, aid, against)}


class HistoricalBody(BaseModel):
    against: str = Field(max_length=36)


@router.post("/assessments/{aid}/analysis/historical", response_model=Data, operation_id="analyze_history")
def analyze_history(aid: str, body: HistoricalBody, db: Session = Depends(get_db), user: User = Depends(Analyst)):
    access.require(db, user, aid, "analyst")
    access.require(db, user, body.against, "viewer")
    created, dup = hyp_svc.persist(db, aid, history.candidates(db, aid, body.against))
    audit(db, actor_id=user.id, action="analysis.historical", resource_type="assessment", resource_id=aid, assessment_id=aid,
          details={"against": body.against, "created": len(created), "skipped_duplicates": dup})
    db.commit()
    return {"data": {"created": len(created), "ids": [h.id for h in created], "skipped_duplicates": dup}}


@router.get("/assessments/{aid}/metrics", response_model=Data, operation_id="assessment_metrics")
def assessment_metrics(aid: str, db: Session = Depends(get_db), user: User = Depends(Viewer)):
    access.require(db, user, aid, "viewer")
    return {"data": metrics.compute(db, [aid])}


@router.get("/metrics", response_model=Data, operation_id="metrics")
def all_metrics(db: Session = Depends(get_db), user: User = Depends(Viewer)):
    ids = db.scalars(access.accessible_ids(user)).all()
    return {"data": metrics.compute(db, ids)}
